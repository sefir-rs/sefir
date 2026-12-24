//! Quotes, and the line pricing shared with invoices.

use sefir::sea_orm::ConnectionTrait;
use sefir_commerce::money::{Currency, Money};
use sefir_commerce::pricing::{Amounts, TaxRate, price_line, sum_lines};
use uuid::Uuid;

use crate::config::FieldServiceConfig;
use crate::db::{QUOTE_LINES, QUOTES, get, parse_uuid, st, ts};
use crate::error::FieldServiceError;
use crate::models::{CreateQuote, DocLine, LineInput, Quote, WorkOrder};
use crate::orders::{load_order_row, load_visible, render_order};
use crate::rows::{parse_currency, rate_from, unsigned};
use crate::service::{FieldService, Viewer};
use crate::status::{LineKind, QuoteStatus, WorkOrderStatus};

/// A request line after pricing.
#[derive(Debug, Clone)]
pub(crate) struct PricedLine {
    pub kind: LineKind,
    pub description: String,
    pub quantity: u32,
    pub unit_price: Money,
    pub rate: TaxRate,
    pub amounts: Amounts,
}

/// Prices request lines with the configured tax mode and returns the totals.
pub(crate) fn price_inputs(
    config: &FieldServiceConfig,
    lines: &[LineInput],
) -> Result<(Vec<PricedLine>, Amounts), FieldServiceError> {
    let mut priced = Vec::with_capacity(lines.len());
    for line in lines {
        let rate = line.tax_rate.unwrap_or(config.default_tax_rate);
        let amounts = price_line(line.unit_price, line.quantity, rate, config.tax_mode)?;
        priced.push(PricedLine {
            kind: line.kind,
            description: line.description.trim().to_owned(),
            quantity: line.quantity,
            unit_price: line.unit_price,
            rate,
            amounts,
        });
    }
    let totals = sum_lines(priced.iter().map(|line| line.amounts), config.currency)?;
    Ok((priced, totals))
}

/// Stores priced lines. `table` and `key` are crate constants, never user input.
pub(crate) async fn insert_lines<C: ConnectionTrait>(
    conn: &C,
    table: &str,
    key: &str,
    id: Uuid,
    lines: &[PricedLine],
) -> Result<(), FieldServiceError> {
    for (position, line) in lines.iter().enumerate() {
        conn.execute(st(
            &format!(
                "INSERT INTO {table} ({key}, position, kind, description, quantity, \
                 unit_price_minor, tax_rate_bps, net_minor, tax_minor, gross_minor) \
                 VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10)"
            ),
            vec![
                id.to_string().into(),
                i32::try_from(position).unwrap_or(i32::MAX).into(),
                line.kind.as_str().into(),
                line.description.clone().into(),
                i32::try_from(line.quantity).unwrap_or(i32::MAX).into(),
                line.unit_price.amount_minor().into(),
                i32::try_from(line.rate.bps()).unwrap_or(0).into(),
                line.amounts.net.amount_minor().into(),
                line.amounts.tax.amount_minor().into(),
                line.amounts.gross.amount_minor().into(),
            ],
        ))
        .await?;
    }
    Ok(())
}

pub(crate) async fn load_lines<C: ConnectionTrait>(
    conn: &C,
    table: &str,
    key: &str,
    id: Uuid,
    currency: Currency,
) -> Result<Vec<DocLine>, FieldServiceError> {
    let rows = conn
        .query_all(st(
            &format!(
                "SELECT kind, description, quantity, unit_price_minor, tax_rate_bps, net_minor, \
                 tax_minor, gross_minor FROM {table} WHERE {key} = $1::uuid ORDER BY position"
            ),
            vec![id.to_string().into()],
        ))
        .await?;
    rows.iter()
        .map(|row| {
            Ok(DocLine {
                kind: LineKind::parse(&get::<String>(row, "kind")?)
                    .ok_or(FieldServiceError::Corrupt("line kind"))?,
                description: get(row, "description")?,
                quantity: unsigned(get(row, "quantity")?, "quantity")?,
                unit_price: Money::new(get(row, "unit_price_minor")?, currency),
                tax_rate: rate_from(get(row, "tax_rate_bps")?)?,
                amounts: Amounts {
                    net: Money::new(get(row, "net_minor")?, currency),
                    tax: Money::new(get(row, "tax_minor")?, currency),
                    gross: Money::new(get(row, "gross_minor")?, currency),
                },
            })
        })
        .collect()
}

pub(crate) async fn load_current_quote<C: ConnectionTrait>(
    conn: &C,
    order_id: Uuid,
) -> Result<Option<Quote>, FieldServiceError> {
    let Some(row) = conn
        .query_one(st(
            &format!(
                "SELECT id::text AS id, version, status, {valid} AS valid_until, notes, net_minor, \
                 tax_minor, gross_minor, currency, {created} AS created_at, {decided} AS decided_at \
                 FROM {QUOTES} WHERE work_order_id = $1::uuid ORDER BY version DESC LIMIT 1",
                valid = ts("valid_until"),
                created = ts("created_at"),
                decided = ts("decided_at"),
            ),
            vec![order_id.to_string().into()],
        ))
        .await?
    else {
        return Ok(None);
    };
    let id = parse_uuid(&get::<String>(&row, "id")?, "quote id")?;
    let currency = parse_currency(&get::<String>(&row, "currency")?)?;
    Ok(Some(Quote {
        id,
        version: unsigned(get(&row, "version")?, "quote version")?,
        status: QuoteStatus::parse(&get::<String>(&row, "status")?)
            .ok_or(FieldServiceError::Corrupt("quote status"))?,
        lines: load_lines(conn, QUOTE_LINES, "quote_id", id, currency).await?,
        totals: Amounts {
            net: Money::new(get(&row, "net_minor")?, currency),
            tax: Money::new(get(&row, "tax_minor")?, currency),
            gross: Money::new(get(&row, "gross_minor")?, currency),
        },
        valid_until: get(&row, "valid_until")?,
        notes: get(&row, "notes")?,
        created_at: get(&row, "created_at")?,
        decided_at: get(&row, "decided_at")?,
    }))
}

impl FieldService {
    /// Sends a quote. Quoting an already quoted order replaces the open quote.
    ///
    /// # Errors
    ///
    /// Returns a validation error, [`FieldServiceError::NotFound`], or
    /// [`FieldServiceError::InvalidTransition`] once the order is approved.
    pub async fn create_quote(
        &self,
        order_id: Uuid,
        input: CreateQuote,
    ) -> Result<WorkOrder, FieldServiceError> {
        let config = self.config();
        input.check(config.currency)?;
        let (priced, totals) = price_inputs(config, &input.lines)?;
        let validity = input
            .valid_days
            .map_or(config.quote_validity.as_secs_f64(), |days| {
                f64::from(days) * 86_400.0
            });

        let tx = self.db().begin().await?;
        let row = load_order_row(&tx, order_id, true)
            .await?
            .ok_or(FieldServiceError::NotFound("work_order"))?;
        match row.status {
            WorkOrderStatus::Requested => {
                row.status.transition(WorkOrderStatus::Quoted)?;
            }
            WorkOrderStatus::Quoted => {}
            other => {
                return Err(FieldServiceError::InvalidTransition(
                    crate::status::InvalidTransition {
                        from: other,
                        to: WorkOrderStatus::Quoted,
                    },
                ));
            }
        }
        tx.execute(st(
            &format!(
                "UPDATE {QUOTES} SET status = 'superseded', decided_at = NOW() \
                 WHERE work_order_id = $1::uuid AND status = 'sent'"
            ),
            vec![order_id.to_string().into()],
        ))
        .await?;
        let version: i32 = tx
            .query_one(st(
                &format!(
                    "SELECT (COALESCE(MAX(version), 0) + 1)::int AS v FROM {QUOTES} \
                     WHERE work_order_id = $1::uuid"
                ),
                vec![order_id.to_string().into()],
            ))
            .await?
            .map(|row| get(&row, "v"))
            .transpose()?
            .unwrap_or(1);
        let quote_id = Uuid::new_v4();
        tx.execute(st(
            &format!(
                "INSERT INTO {QUOTES} (id, work_order_id, version, status, valid_until, notes, \
                 net_minor, tax_minor, gross_minor, currency) \
                 VALUES ($1::uuid, $2::uuid, $3, 'sent', NOW() + $4::float8 * INTERVAL '1 second', \
                 $5, $6, $7, $8, $9)"
            ),
            vec![
                quote_id.to_string().into(),
                order_id.to_string().into(),
                version.into(),
                validity.into(),
                input
                    .notes
                    .clone()
                    .unwrap_or_default()
                    .trim()
                    .to_owned()
                    .into(),
                totals.net.amount_minor().into(),
                totals.tax.amount_minor().into(),
                totals.gross.amount_minor().into(),
                config.currency.code().into(),
            ],
        ))
        .await?;
        insert_lines(&tx, QUOTE_LINES, "quote_id", quote_id, &priced).await?;
        tx.execute(st(
            "UPDATE sefir_fs_work_orders SET status = 'quoted' WHERE id = $1::uuid",
            vec![order_id.to_string().into()],
        ))
        .await?;
        let row = load_order_row(&tx, order_id, false)
            .await?
            .ok_or(FieldServiceError::Corrupt("work order vanished"))?;
        let order = render_order(&tx, row, &Viewer::Admin).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(order)
    }

    /// Accepts the open quote on the customer's order.
    ///
    /// # Errors
    ///
    /// Returns a conflict when no open quote exists or it has expired.
    pub async fn accept_quote(
        &self,
        order_id: Uuid,
        customer: &str,
    ) -> Result<WorkOrder, FieldServiceError> {
        self.decide_quote(order_id, customer, true).await
    }

    /// Rejects the open quote; the order returns to `requested` so the company
    /// can quote again.
    ///
    /// # Errors
    ///
    /// Returns a conflict when no open quote exists.
    pub async fn reject_quote(
        &self,
        order_id: Uuid,
        customer: &str,
    ) -> Result<WorkOrder, FieldServiceError> {
        self.decide_quote(order_id, customer, false).await
    }

    async fn decide_quote(
        &self,
        order_id: Uuid,
        customer: &str,
        accept: bool,
    ) -> Result<WorkOrder, FieldServiceError> {
        let viewer = Viewer::Customer(customer.to_owned());
        let next = if accept {
            WorkOrderStatus::Approved
        } else {
            WorkOrderStatus::Requested
        };
        let tx = self.db().begin().await?;
        let row = load_visible(&tx, order_id, &viewer, true).await?;
        row.status.transition(next)?;
        let quote = tx
            .query_one(st(
                &format!(
                    "SELECT id::text AS id, status, (valid_until > NOW()) AS open FROM {QUOTES} \
                     WHERE work_order_id = $1::uuid ORDER BY version DESC LIMIT 1 FOR UPDATE"
                ),
                vec![order_id.to_string().into()],
            ))
            .await?
            .ok_or(FieldServiceError::NotFound("quote"))?;
        if get::<String>(&quote, "status")? != QuoteStatus::Sent.as_str() {
            return Err(FieldServiceError::conflict(
                "quote_not_open",
                "There is no open quote to decide.",
            ));
        }
        if accept && !get::<bool>(&quote, "open")? {
            return Err(FieldServiceError::conflict(
                "quote_expired",
                "This quote has expired. Ask for a new one.",
            ));
        }
        let quote_id = get::<String>(&quote, "id")?;
        tx.execute(st(
            &format!("UPDATE {QUOTES} SET status = $2, decided_at = NOW() WHERE id = $1::uuid"),
            vec![
                quote_id.into(),
                (if accept {
                    QuoteStatus::Accepted
                } else {
                    QuoteStatus::Rejected
                })
                .as_str()
                .into(),
            ],
        ))
        .await?;
        tx.execute(st(
            "UPDATE sefir_fs_work_orders SET status = $2 WHERE id = $1::uuid",
            vec![order_id.to_string().into(), next.as_str().into()],
        ))
        .await?;
        let row = load_order_row(&tx, order_id, false)
            .await?
            .ok_or(FieldServiceError::Corrupt("work order vanished"))?;
        let order = render_order(&tx, row, &viewer).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(order)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sefir_commerce::pricing::TaxMode;

    fn line(price: i64, quantity: u32, rate: Option<u32>) -> LineInput {
        LineInput {
            kind: LineKind::Labor,
            description: "  Work  ".to_owned(),
            quantity,
            unit_price: Money::new(price, Currency::Try),
            tax_rate: rate.map(|bps| TaxRate::from_bps(bps).unwrap()),
        }
    }

    #[test]
    fn lines_use_the_configured_mode_and_default_rate() {
        let config = FieldServiceConfig::new(Currency::Try)
            .tax_mode(TaxMode::Exclusive)
            .default_tax_rate(TaxRate::from_bps(1_800).unwrap());
        let (priced, totals) =
            price_inputs(&config, &[line(10_000, 2, None), line(5_000, 1, Some(0))]).unwrap();
        assert_eq!(priced[0].description, "Work", "descriptions are trimmed");
        assert_eq!(priced[0].amounts.tax.amount_minor(), 3_600);
        assert_eq!(priced[1].amounts.tax.amount_minor(), 0);
        assert_eq!(totals.net.amount_minor(), 25_000);
        assert_eq!(totals.gross.amount_minor(), 28_600);
        assert_eq!(
            totals.net.amount_minor() + totals.tax.amount_minor(),
            totals.gross.amount_minor()
        );
    }

    #[test]
    fn the_documented_limits_cannot_overflow() {
        let config = FieldServiceConfig::new(Currency::Try).tax_mode(TaxMode::Exclusive);
        let max = line(
            sefir_commerce::money::MAX_PRICE_MINOR,
            crate::models::MAX_LINE_QUANTITY,
            Some(10_000),
        );
        let lines = vec![max; crate::models::MAX_DOC_LINES];
        let (_, totals) = price_inputs(&config, &lines).unwrap();
        assert!(totals.gross.amount_minor() > 0);
    }
}
