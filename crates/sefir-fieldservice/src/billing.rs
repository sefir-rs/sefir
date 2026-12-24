//! Invoices and payments.
//!
//! An invoice bills a completed work order, may exceed the accepted quote by at
//! most the configured tolerance, and is paid through a `PaymentProvider`.
//! Payment events are authenticated, deduplicated by event id, and checked
//! against the invoice amount; anything that cannot be applied is flagged for
//! refund instead of being dropped.

use std::time::SystemTime;

use http::HeaderMap;
use sefir::sea_orm::ConnectionTrait;
use sefir_commerce::models::{PaymentIntentView, PaymentSummary, WebhookOutcome};
use sefir_commerce::money::Money;
use sefir_commerce::payment::{
    IntentRequest, PaymentError, PaymentStatus, WebhookEvent, WebhookKind,
};
use sefir_commerce::pricing::Amounts;
use uuid::Uuid;

use crate::db::{
    EVENTS, INVOICE_LINES, INVOICES, ORDERS, PAYMENTS, QUOTES, get, parse_uuid, st, ts,
};
use crate::error::FieldServiceError;
use crate::models::{CreateInvoice, Invoice, InvoiceBrief};
use crate::quotes::{insert_lines, load_lines, price_inputs};
use crate::rows::parse_currency;
use crate::service::{FieldService, Viewer};
use crate::status::{InvoiceStatus, WorkOrderStatus};

/// The largest total an invoice may have given the accepted quote.
pub(crate) fn invoice_ceiling(quote_gross: i64, overrun_bps: u32) -> Option<i64> {
    let extra = i128::from(quote_gross) * i128::from(overrun_bps) / 10_000;
    i64::try_from(i128::from(quote_gross) + extra).ok()
}

pub(crate) async fn load_invoice_brief<C: ConnectionTrait>(
    conn: &C,
    order_id: Uuid,
) -> Result<Option<InvoiceBrief>, FieldServiceError> {
    let Some(row) = conn
        .query_one(st(
            &format!(
                "SELECT id::text AS id, number, status, gross_minor, currency FROM {INVOICES} \
                 WHERE work_order_id = $1::uuid AND status <> 'void' \
                 ORDER BY created_at DESC LIMIT 1"
            ),
            vec![order_id.to_string().into()],
        ))
        .await?
    else {
        return Ok(None);
    };
    let currency = parse_currency(&get::<String>(&row, "currency")?)?;
    Ok(Some(InvoiceBrief {
        id: parse_uuid(&get::<String>(&row, "id")?, "invoice id")?,
        number: get(&row, "number")?,
        status: InvoiceStatus::parse(&get::<String>(&row, "status")?)
            .ok_or(FieldServiceError::Corrupt("invoice status"))?,
        gross: Money::new(get(&row, "gross_minor")?, currency),
    }))
}

struct LoadedInvoice {
    invoice: Invoice,
    customer_id: String,
}

fn invoice_visible(loaded: &LoadedInvoice, viewer: &Viewer) -> bool {
    match viewer {
        Viewer::Admin => true,
        Viewer::Customer(customer) => loaded.customer_id == *customer,
        Viewer::Technician(_) => false,
    }
}

async fn load_invoice<C: ConnectionTrait>(
    conn: &C,
    id: Uuid,
    lock: bool,
) -> Result<Option<LoadedInvoice>, FieldServiceError> {
    let mut sql = format!(
        "SELECT i.id::text AS id, i.number AS number, i.work_order_id::text AS work_order_id, \
         i.status AS status, i.net_minor AS net_minor, i.tax_minor AS tax_minor, \
         i.gross_minor AS gross_minor, i.currency AS currency, i.needs_refund AS needs_refund, \
         {created} AS created_at, {paid} AS paid_at, {voided} AS voided_at, o.customer_id AS customer_id \
         FROM {INVOICES} i JOIN {ORDERS} o ON o.id = i.work_order_id WHERE i.id = $1::uuid",
        created = ts("i.created_at"),
        paid = ts("i.paid_at"),
        voided = ts("i.voided_at"),
    );
    if lock {
        sql.push_str(" FOR UPDATE OF i");
    }
    let Some(row) = conn
        .query_one(st(&sql, vec![id.to_string().into()]))
        .await?
    else {
        return Ok(None);
    };
    let currency = parse_currency(&get::<String>(&row, "currency")?)?;
    let payment = conn
        .query_one(st(
            &format!(
                "SELECT id::text AS id, provider, status FROM {PAYMENTS} \
                 WHERE invoice_id = $1::uuid ORDER BY created_at DESC, id DESC LIMIT 1"
            ),
            vec![id.to_string().into()],
        ))
        .await?
        .map(|payment| {
            Ok::<_, FieldServiceError>(PaymentSummary {
                id: parse_uuid(&get::<String>(&payment, "id")?, "payment id")?,
                provider: get(&payment, "provider")?,
                status: PaymentStatus::parse(&get::<String>(&payment, "status")?)
                    .ok_or(FieldServiceError::Corrupt("payment status"))?,
            })
        })
        .transpose()?;
    Ok(Some(LoadedInvoice {
        customer_id: get(&row, "customer_id")?,
        invoice: Invoice {
            id,
            number: get(&row, "number")?,
            work_order_id: parse_uuid(&get::<String>(&row, "work_order_id")?, "work order id")?,
            status: InvoiceStatus::parse(&get::<String>(&row, "status")?)
                .ok_or(FieldServiceError::Corrupt("invoice status"))?,
            lines: load_lines(conn, INVOICE_LINES, "invoice_id", id, currency).await?,
            totals: Amounts {
                net: Money::new(get(&row, "net_minor")?, currency),
                tax: Money::new(get(&row, "tax_minor")?, currency),
                gross: Money::new(get(&row, "gross_minor")?, currency),
            },
            needs_refund: get(&row, "needs_refund")?,
            payment,
            created_at: get(&row, "created_at")?,
            paid_at: get(&row, "paid_at")?,
            voided_at: get(&row, "voided_at")?,
        },
    }))
}

impl FieldService {
    /// Bills a completed work order.
    ///
    /// # Errors
    ///
    /// Returns a conflict unless the order is completed, has an accepted quote,
    /// is not a warranty visit, has no live invoice, and the total stays within
    /// the quote plus the configured tolerance.
    pub async fn create_invoice(
        &self,
        order_id: Uuid,
        input: CreateInvoice,
    ) -> Result<Invoice, FieldServiceError> {
        let config = self.config();
        input.check(config.currency)?;
        let (priced, totals) = price_inputs(config, &input.lines)?;

        let tx = self.db().begin().await?;
        let order = crate::orders::load_order_row(&tx, order_id, true)
            .await?
            .ok_or(FieldServiceError::NotFound("work_order"))?;
        if order.status != WorkOrderStatus::Completed {
            return Err(FieldServiceError::conflict(
                "order_not_completed",
                "Only completed work can be invoiced.",
            ));
        }
        if order.warranty_of.is_some() {
            return Err(FieldServiceError::conflict(
                "warranty_visit_not_billable",
                "Warranty visits are not invoiced.",
            ));
        }
        let quote_gross: Option<i64> = tx
            .query_one(st(
                &format!(
                    "SELECT gross_minor FROM {QUOTES} WHERE work_order_id = $1::uuid \
                     AND status = 'accepted' ORDER BY version DESC LIMIT 1"
                ),
                vec![order_id.to_string().into()],
            ))
            .await?
            .map(|row| get(&row, "gross_minor"))
            .transpose()?;
        let quote_gross = quote_gross.ok_or(FieldServiceError::conflict(
            "no_accepted_quote",
            "The work order has no accepted quote to invoice against.",
        ))?;
        let ceiling = invoice_ceiling(quote_gross, config.max_invoice_overrun_bps)
            .ok_or(FieldServiceError::Corrupt("invoice ceiling overflow"))?;
        if totals.gross.amount_minor() > ceiling {
            return Err(FieldServiceError::conflict(
                "invoice_exceeds_quote",
                "The invoice total exceeds the accepted quote by more than the allowed tolerance.",
            ));
        }

        let id = Uuid::new_v4();
        tx.execute(st(
            &format!(
                "INSERT INTO {INVOICES} (id, number, work_order_id, status, net_minor, tax_minor, \
                 gross_minor, currency) VALUES ($1::uuid, \
                 'INV-' || lpad(nextval('sefir_fs_invoice_seq')::text, 8, '0'), $2::uuid, 'issued', \
                 $3, $4, $5, $6)"
            ),
            vec![
                id.to_string().into(),
                order_id.to_string().into(),
                totals.net.amount_minor().into(),
                totals.tax.amount_minor().into(),
                totals.gross.amount_minor().into(),
                config.currency.code().into(),
            ],
        ))
        .await
        .map_err(|error| {
            FieldServiceError::unique_or_db(
                error,
                FieldServiceError::conflict("invoice_exists", "This work order already has an invoice."),
            )
        })?;
        insert_lines(&tx, INVOICE_LINES, "invoice_id", id, &priced).await?;
        let loaded = load_invoice(&tx, id, false)
            .await?
            .ok_or(FieldServiceError::Corrupt("invoice missing after insert"))?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(loaded.invoice)
    }

    /// Loads an invoice as `viewer` may see it.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::NotFound`] for unknown invoices and for
    /// other customers' invoices.
    pub async fn get_invoice(
        &self,
        id: Uuid,
        viewer: &Viewer,
    ) -> Result<Invoice, FieldServiceError> {
        match load_invoice(self.conn(), id, false).await? {
            Some(loaded) if invoice_visible(&loaded, viewer) => Ok(loaded.invoice),
            _ => Err(FieldServiceError::NotFound("invoice")),
        }
    }

    /// Voids an unpaid invoice so a corrected one can be issued.
    ///
    /// # Errors
    ///
    /// Returns a conflict unless the invoice is waiting for payment.
    pub async fn void_invoice(&self, id: Uuid) -> Result<Invoice, FieldServiceError> {
        let tx = self.db().begin().await?;
        let loaded = load_invoice(&tx, id, true)
            .await?
            .ok_or(FieldServiceError::NotFound("invoice"))?;
        if loaded.invoice.status != InvoiceStatus::Issued {
            return Err(FieldServiceError::conflict(
                "invoice_not_voidable",
                "Only invoices waiting for payment can be voided.",
            ));
        }
        tx.execute(st(
            &format!(
                "UPDATE {INVOICES} SET status = 'void', voided_at = NOW() WHERE id = $1::uuid"
            ),
            vec![id.to_string().into()],
        ))
        .await?;
        tx.execute(st(
            &format!(
                "UPDATE {PAYMENTS} SET status = 'cancelled', updated_at = NOW() \
                 WHERE invoice_id = $1::uuid AND status = 'pending'"
            ),
            vec![id.to_string().into()],
        ))
        .await?;
        let loaded = load_invoice(&tx, id, false)
            .await?
            .ok_or(FieldServiceError::Corrupt("invoice vanished"))?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(loaded.invoice)
    }

    /// Starts a payment for an issued invoice and returns what the client needs
    /// to finish it. Earlier unfinished attempts are cancelled.
    ///
    /// # Errors
    ///
    /// Returns a conflict when the invoice is not waiting for payment, or a
    /// provider error.
    pub async fn start_payment(
        &self,
        invoice_id: Uuid,
        customer: &str,
    ) -> Result<PaymentIntentView, FieldServiceError> {
        let viewer = Viewer::Customer(customer.to_owned());
        let ensure = |loaded: &LoadedInvoice| -> Result<(), FieldServiceError> {
            if loaded.invoice.status == InvoiceStatus::Issued {
                Ok(())
            } else {
                Err(FieldServiceError::conflict(
                    "invoice_not_payable",
                    "The invoice is not waiting for payment.",
                ))
            }
        };
        let (number, amount) = {
            let tx = self.db().begin().await?;
            let loaded = load_invoice(&tx, invoice_id, true)
                .await?
                .filter(|loaded| invoice_visible(loaded, &viewer))
                .ok_or(FieldServiceError::NotFound("invoice"))?;
            ensure(&loaded)?;
            let result = (loaded.invoice.number.clone(), loaded.invoice.totals.gross);
            tx.commit().await.map_err(FieldServiceError::from)?;
            result
        };

        let provider = self.provider();
        let request = IntentRequest {
            order_id: invoice_id.to_string(),
            order_number: number,
            amount,
        };
        let intent = tokio::time::timeout(
            self.config().provider_timeout,
            provider.create_intent(&request),
        )
        .await
        .map_err(|_| FieldServiceError::Provider(PaymentError::Provider("timed out".to_owned())))?
        .map_err(FieldServiceError::Provider)?;

        let tx = self.db().begin().await?;
        let loaded = load_invoice(&tx, invoice_id, true)
            .await?
            .filter(|loaded| invoice_visible(loaded, &viewer))
            .ok_or(FieldServiceError::NotFound("invoice"))?;
        if let Err(error) = ensure(&loaded) {
            tracing::warn!(
                invoice = %loaded.invoice.number,
                provider_ref = %intent.provider_ref,
                "invoice changed while the payment intent was being created; intent is orphaned"
            );
            return Err(error);
        }
        tx.execute(st(
            &format!(
                "UPDATE {PAYMENTS} SET status = 'cancelled', updated_at = NOW() \
                 WHERE invoice_id = $1::uuid AND status = 'pending'"
            ),
            vec![invoice_id.to_string().into()],
        ))
        .await?;
        let payment_id = Uuid::new_v4();
        tx.execute(st(
            &format!(
                "INSERT INTO {PAYMENTS} (id, invoice_id, provider, provider_ref, status, \
                 amount_minor, currency) VALUES ($1::uuid, $2::uuid, $3, $4, 'pending', $5, $6)"
            ),
            vec![
                payment_id.to_string().into(),
                invoice_id.to_string().into(),
                provider.name().into(),
                intent.provider_ref.clone().into(),
                amount.amount_minor().into(),
                amount.currency().code().into(),
            ],
        ))
        .await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(PaymentIntentView {
            payment_id,
            provider: provider.name().to_owned(),
            provider_ref: intent.provider_ref,
            client_secret: intent
                .client_secret
                .map(|secret| secret.expose_secret().clone()),
            amount,
            test_mode: provider.is_test_mode(),
        })
    }

    /// Authenticates and applies a payment provider webhook. Safe to call
    /// repeatedly with the same event.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Webhook`] for an unauthenticated or
    /// malformed request and [`FieldServiceError::NotFound`] for an unknown
    /// payment (providers retry, which covers the window before the payment row
    /// is committed).
    pub async fn handle_webhook(
        &self,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<WebhookOutcome, FieldServiceError> {
        let provider = self.provider();
        let event = provider
            .parse_webhook(headers, body, SystemTime::now())
            .map_err(FieldServiceError::Webhook)?;
        self.apply_event(provider.name(), event).await
    }

    async fn apply_event(
        &self,
        provider: &str,
        event: WebhookEvent,
    ) -> Result<WebhookOutcome, FieldServiceError> {
        let found = self
            .conn()
            .query_one(st(
                &format!(
                    "SELECT invoice_id::text AS invoice_id FROM {PAYMENTS} \
                     WHERE provider = $1 AND provider_ref = $2"
                ),
                vec![provider.into(), event.provider_ref.clone().into()],
            ))
            .await?
            .ok_or(FieldServiceError::NotFound("payment"))?;
        let invoice_id = parse_uuid(&get::<String>(&found, "invoice_id")?, "payment invoice id")?;

        let tx = self.db().begin().await?;
        let loaded = load_invoice(&tx, invoice_id, true)
            .await?
            .ok_or(FieldServiceError::Corrupt("payment without invoice"))?;
        let recorded = tx
            .execute(st(
                &format!("INSERT INTO {EVENTS} (provider, event_id) VALUES ($1, $2) ON CONFLICT DO NOTHING"),
                vec![provider.into(), event.event_id.clone().into()],
            ))
            .await?;
        if recorded.rows_affected() == 0 {
            return Ok(WebhookOutcome::Duplicate);
        }
        let payment = tx
            .query_one(st(
                &format!(
                    "SELECT id::text AS id, status, amount_minor, currency FROM {PAYMENTS} \
                     WHERE provider = $1 AND provider_ref = $2 FOR UPDATE"
                ),
                vec![provider.into(), event.provider_ref.clone().into()],
            ))
            .await?
            .ok_or(FieldServiceError::Corrupt("payment vanished"))?;
        let payment_id = get::<String>(&payment, "id")?;
        let status = PaymentStatus::parse(&get::<String>(&payment, "status")?)
            .ok_or(FieldServiceError::Corrupt("payment status"))?;
        let expected = Money::new(
            get(&payment, "amount_minor")?,
            parse_currency(&get::<String>(&payment, "currency")?)?,
        );

        let set_payment = |new: PaymentStatus| {
            st(
                &format!(
                    "UPDATE {PAYMENTS} SET status = $2, updated_at = NOW() WHERE id = $1::uuid"
                ),
                vec![payment_id.clone().into(), new.as_str().into()],
            )
        };
        let flag_refund = || {
            st(
                &format!("UPDATE {INVOICES} SET needs_refund = TRUE WHERE id = $1::uuid"),
                vec![invoice_id.to_string().into()],
            )
        };

        let outcome = match event.kind {
            WebhookKind::Failed => {
                if status == PaymentStatus::Pending {
                    tx.execute(set_payment(PaymentStatus::Failed)).await?;
                    WebhookOutcome::Recorded
                } else {
                    WebhookOutcome::Ignored
                }
            }
            WebhookKind::Succeeded => {
                if matches!(
                    status,
                    PaymentStatus::Succeeded | PaymentStatus::RefundRequired
                ) {
                    WebhookOutcome::Ignored
                } else if event.amount != expected || loaded.invoice.status != InvoiceStatus::Issued
                {
                    tx.execute(set_payment(PaymentStatus::RefundRequired))
                        .await?;
                    tx.execute(flag_refund()).await?;
                    WebhookOutcome::RefundRequired
                } else {
                    tx.execute(st(
                        &format!(
                            "UPDATE {INVOICES} SET status = 'paid', paid_at = NOW() WHERE id = $1::uuid"
                        ),
                        vec![invoice_id.to_string().into()],
                    ))
                    .await?;
                    tx.execute(set_payment(PaymentStatus::Succeeded)).await?;
                    tx.execute(st(
                        &format!(
                            "UPDATE {PAYMENTS} SET status = 'cancelled', updated_at = NOW() \
                             WHERE invoice_id = $1::uuid AND status = 'pending' AND id <> $2::uuid"
                        ),
                        vec![invoice_id.to_string().into(), payment_id.clone().into()],
                    ))
                    .await?;
                    WebhookOutcome::Paid
                }
            }
        };
        tx.commit().await.map_err(FieldServiceError::from)?;
        if outcome == WebhookOutcome::RefundRequired {
            tracing::warn!(invoice = %loaded.invoice.number, "payment received that needs a refund");
        }
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ceiling_adds_the_tolerance_and_never_overflows() {
        assert_eq!(invoice_ceiling(10_000, 1_000), Some(11_000));
        assert_eq!(invoice_ceiling(10_000, 0), Some(10_000));
        assert_eq!(
            invoice_ceiling(10_001, 1_000),
            Some(11_001),
            "fractions round down"
        );
        assert_eq!(invoice_ceiling(0, 10_000), Some(0));
        assert_eq!(invoice_ceiling(i64::MAX, 10_000), None);
        assert_eq!(invoice_ceiling(i64::MAX, 0), Some(i64::MAX));
    }

    #[test]
    fn technicians_never_see_invoices() {
        let loaded = LoadedInvoice {
            customer_id: "alice".into(),
            invoice: Invoice {
                id: Uuid::nil(),
                number: "INV-1".into(),
                work_order_id: Uuid::nil(),
                status: InvoiceStatus::Issued,
                lines: Vec::new(),
                totals: Amounts::zero(sefir_commerce::money::Currency::Try),
                needs_refund: false,
                payment: None,
                created_at: String::new(),
                paid_at: None,
                voided_at: None,
            },
        };
        assert!(invoice_visible(&loaded, &Viewer::Admin));
        assert!(invoice_visible(&loaded, &Viewer::Customer("alice".into())));
        assert!(!invoice_visible(&loaded, &Viewer::Customer("bob".into())));
        assert!(!invoice_visible(&loaded, &Viewer::Technician(Uuid::nil())));
    }
}
