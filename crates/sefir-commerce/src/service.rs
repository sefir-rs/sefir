//! The commerce service: catalog, carts, checkout, payments, and fulfilment.
//!
//! # Concurrency model
//!
//! Every state change runs in one PostgreSQL transaction and takes row locks
//! in a fixed order, so concurrent requests cannot deadlock:
//!
//! 1. the per-owner advisory lock (carts and checkout),
//! 2. the order row,
//! 3. payment rows,
//! 4. product rows, always sorted by id.
//!
//! Stock is *reserved* at checkout and *committed* when the payment succeeds.
//! A `CHECK (stock_reserved <= stock_on_hand)` constraint backs this up, so a
//! bug here can fail a request but never oversell.
//!
//! Payment provider calls happen outside database transactions so a slow
//! provider cannot hold locks.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use http::HeaderMap;
use sefir::sea_orm::{ConnectionTrait, DatabaseBackend, QueryResult, Statement, TryGetable, Value};
use sefir::{Cursor, Database, PageQuery};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::CommerceConfig;
use crate::error::CommerceError;
use crate::models::{
    AdjustStock, Cart, CartLine, CheckoutRequest, CreateProduct, LineIssue, MAX_CART_LINES,
    MAX_STOCK, Order, OrderLine, OrderListQuery, OrderSummary, Paged, PaymentIntentView,
    PaymentSummary, Product, ShippingAddress, UpdateProduct, WebhookOutcome,
};
use crate::money::{Currency, Money};
use crate::order::OrderStatus;
use crate::payment::{
    IntentRequest, PaymentError, PaymentProvider, PaymentStatus, WebhookEvent, WebhookKind,
};
use crate::pricing::{Amounts, TaxMode, TaxRate, price_line, sum_lines};
use crate::schema::ensure_schema;

const PRODUCTS: &str = "sefir_commerce_products";
const CART: &str = "sefir_commerce_cart_items";
const ORDERS: &str = "sefir_commerce_orders";
const LINES: &str = "sefir_commerce_order_lines";
const PAYMENTS: &str = "sefir_commerce_payments";
const EVENTS: &str = "sefir_commerce_webhook_events";
/// Latest sort-key timestamp accepted in a cursor (year 2100, in microseconds).
const MAX_CURSOR_MICROS: i64 = 4_102_444_800_000_000;
/// Orders processed per call of [`CommerceService::expire_reservations`].
pub const MAX_EXPIRY_BATCH: u32 = 500;
/// How long processed webhook event ids are remembered for deduplication.
pub const WEBHOOK_EVENT_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

fn st(sql: &str, values: Vec<Value>) -> Statement {
    Statement::from_sql_and_values(DatabaseBackend::Postgres, sql, values)
}

/// SQL for an RFC 3339 UTC string with microsecond precision.
fn ts(column: &str) -> String {
    format!("to_char({column} AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")
}

fn micros(column: &str) -> String {
    format!("(EXTRACT(EPOCH FROM {column}) * 1000000)::bigint")
}

fn get<T: TryGetable>(row: &QueryResult, column: &str) -> Result<T, CommerceError> {
    row.try_get("", column).map_err(CommerceError::from)
}

fn parse_uuid(text: &str, what: &'static str) -> Result<Uuid, CommerceError> {
    Uuid::parse_str(text).map_err(|_| CommerceError::Corrupt(what))
}

fn parse_currency(code: &str) -> Result<Currency, CommerceError> {
    Currency::from_code(code).ok_or(CommerceError::Corrupt("currency code"))
}

fn rate_from(bps: i32) -> Result<TaxRate, CommerceError> {
    let bps = u32::try_from(bps).map_err(|_| CommerceError::Corrupt("tax rate"))?;
    Ok(TaxRate::from_bps(bps)?)
}

fn quantity_from(quantity: i32) -> Result<u32, CommerceError> {
    u32::try_from(quantity).map_err(|_| CommerceError::Corrupt("quantity"))
}

#[derive(Serialize, Deserialize)]
struct KeyCursor {
    /// Sort key: creation time in microseconds since the Unix epoch.
    t: i64,
    id: Uuid,
}

fn decode_cursor(query: &PageQuery) -> Result<Option<KeyCursor>, CommerceError> {
    let Some(cursor) = query.decode_cursor::<KeyCursor>()? else {
        return Ok(None);
    };
    if !(0..=MAX_CURSOR_MICROS).contains(&cursor.t) {
        return Err(CommerceError::Api(sefir::ApiError::bad_request(
            "The cursor is not valid.",
        )));
    }
    Ok(Some(cursor))
}

fn cursor_clause(alias: &str, values: &mut Vec<Value>, cursor: &KeyCursor) -> String {
    values.push(Value::from(cursor.t));
    let time = values.len();
    values.push(Value::from(cursor.id.to_string()));
    let id = values.len();
    format!(
        " AND ({alias}.created_at, {alias}.id) < \
         ('epoch'::timestamptz + ${time}::float8 * INTERVAL '1 microsecond', ${id}::uuid)"
    )
}

fn finish_page<T>(mut items: Vec<(T, KeyCursor)>, limit: u32) -> Result<Paged<T>, CommerceError> {
    let limit = limit as usize;
    let has_more = items.len() > limit;
    items.truncate(limit);
    let next_cursor = if has_more {
        match items.last() {
            Some((_, key)) => Some(Cursor::encode(key)?),
            None => None,
        }
    } else {
        None
    };
    Ok(Paged {
        items: items.into_iter().map(|(item, _)| item).collect(),
        next_cursor,
    })
}

fn product_columns(alias: &str) -> String {
    format!(
        "{a}.id::text AS id, {a}.sku AS sku, {a}.name AS name, {a}.description AS description, \
         {a}.price_minor AS price_minor, {a}.currency AS currency, {a}.tax_rate_bps AS tax_rate_bps, \
         {a}.stock_on_hand AS stock_on_hand, {a}.stock_reserved AS stock_reserved, {a}.active AS active, \
         {created} AS created_at, {updated} AS updated_at, {micros} AS created_micros",
        a = alias,
        created = ts(&format!("{alias}.created_at")),
        updated = ts(&format!("{alias}.updated_at")),
        micros = micros(&format!("{alias}.created_at")),
    )
}

fn product_from_row(row: &QueryResult) -> Result<(Product, KeyCursor), CommerceError> {
    let id = parse_uuid(&get::<String>(row, "id")?, "product id")?;
    let currency = parse_currency(&get::<String>(row, "currency")?)?;
    let on_hand: i32 = get(row, "stock_on_hand")?;
    let reserved: i32 = get(row, "stock_reserved")?;
    let product = Product {
        id,
        sku: get(row, "sku")?,
        name: get(row, "name")?,
        description: get(row, "description")?,
        price: Money::new(get(row, "price_minor")?, currency),
        tax_rate: rate_from(get(row, "tax_rate_bps")?)?,
        stock_on_hand: on_hand,
        stock_reserved: reserved,
        available: on_hand.saturating_sub(reserved).max(0),
        active: get(row, "active")?,
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
    };
    Ok((
        product,
        KeyCursor {
            t: get(row, "created_micros")?,
            id,
        },
    ))
}

fn order_columns(alias: &str) -> String {
    let a = alias;
    format!(
        "{a}.id::text AS id, {a}.number AS number, {a}.owner_id AS owner_id, {a}.status AS status, \
         {a}.currency AS currency, {a}.tax_inclusive AS tax_inclusive, {a}.net_minor AS net_minor, \
         {a}.tax_minor AS tax_minor, {a}.gross_minor AS gross_minor, {a}.email AS email, \
         {a}.shipping::text AS shipping, {a}.needs_refund AS needs_refund, \
         {reservation} AS reservation_expires_at, {created} AS created_at, {paid} AS paid_at, \
         {shipped} AS shipped_at, {delivered} AS delivered_at, {cancelled} AS cancelled_at, \
         ({a}.reservation_expires_at IS NOT NULL AND {a}.reservation_expires_at <= NOW()) AS expired, \
         {micros} AS created_micros",
        reservation = ts(&format!("{a}.reservation_expires_at")),
        created = ts(&format!("{a}.created_at")),
        paid = ts(&format!("{a}.paid_at")),
        shipped = ts(&format!("{a}.shipped_at")),
        delivered = ts(&format!("{a}.delivered_at")),
        cancelled = ts(&format!("{a}.cancelled_at")),
        micros = micros(&format!("{a}.created_at")),
    )
}

struct LoadedOrder {
    order: Order,
    expired: bool,
    key: KeyCursor,
}

fn order_from_row(row: &QueryResult) -> Result<LoadedOrder, CommerceError> {
    let id = parse_uuid(&get::<String>(row, "id")?, "order id")?;
    let currency = parse_currency(&get::<String>(row, "currency")?)?;
    let status_text: String = get(row, "status")?;
    let status = OrderStatus::parse(&status_text).ok_or(CommerceError::Corrupt("order status"))?;
    let shipping_text: String = get(row, "shipping")?;
    let shipping: ShippingAddress = serde_json::from_str(&shipping_text)
        .map_err(|_| CommerceError::Corrupt("order shipping address"))?;
    let totals = Amounts {
        net: Money::new(get(row, "net_minor")?, currency),
        tax: Money::new(get(row, "tax_minor")?, currency),
        gross: Money::new(get(row, "gross_minor")?, currency),
    };
    Ok(LoadedOrder {
        expired: get(row, "expired")?,
        key: KeyCursor {
            t: get(row, "created_micros")?,
            id,
        },
        order: Order {
            id,
            number: get(row, "number")?,
            status,
            currency,
            tax_mode: TaxMode::from_includes_tax(get(row, "tax_inclusive")?),
            totals,
            lines: Vec::new(),
            email: get(row, "email")?,
            shipping,
            reservation_expires_at: get(row, "reservation_expires_at")?,
            needs_refund: get(row, "needs_refund")?,
            payment: None,
            created_at: get(row, "created_at")?,
            paid_at: get(row, "paid_at")?,
            shipped_at: get(row, "shipped_at")?,
            delivered_at: get(row, "delivered_at")?,
            cancelled_at: get(row, "cancelled_at")?,
        },
    })
}

struct Inner {
    db: Database,
    config: CommerceConfig,
    provider: Arc<dyn PaymentProvider>,
}

/// The e-commerce service. Cloning is cheap; register one instance with
/// `App::state(...)`.
#[derive(Clone)]
pub struct CommerceService {
    inner: Arc<Inner>,
}

impl fmt::Debug for CommerceService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommerceService")
            .field("currency", &self.inner.config.currency)
            .field("provider", &self.inner.provider.name())
            .finish_non_exhaustive()
    }
}

impl CommerceService {
    /// Creates the service.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::Config`] for invalid settings.
    pub fn new(
        db: Database,
        config: CommerceConfig,
        provider: Arc<dyn PaymentProvider>,
    ) -> Result<Self, CommerceError> {
        config.validate()?;
        Ok(Self {
            inner: Arc::new(Inner {
                db,
                config,
                provider,
            }),
        })
    }

    /// Creates the database tables if they are missing.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::Database`] when a statement fails.
    pub async fn migrate(&self) -> Result<(), CommerceError> {
        ensure_schema(&self.inner.db).await
    }

    /// The shop configuration.
    #[must_use]
    pub fn config(&self) -> &CommerceConfig {
        &self.inner.config
    }

    /// Returns `true` when the provider never moves real money.
    #[must_use]
    pub fn is_test_mode(&self) -> bool {
        self.inner.provider.is_test_mode()
    }

    /// Returns configuration problems that make the shop unsuitable for
    /// production. Wire this into `App::validate_production` style checks.
    #[must_use]
    pub fn production_issues(&self) -> Vec<&'static str> {
        let mut issues = Vec::new();
        if self.inner.provider.is_test_mode() {
            issues.push("the payment provider is a test provider that never moves real money");
        }
        issues
    }

    fn conn(&self) -> &sefir::sea_orm::DatabaseConnection {
        self.inner.db.connection()
    }

    // ----------------------------------------------------------------- catalog

    /// Creates a product.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::Validation`] or [`CommerceError::SkuTaken`].
    pub async fn create_product(&self, input: CreateProduct) -> Result<Product, CommerceError> {
        input.check(self.inner.config.currency)?;
        let rate = input.tax_rate.unwrap_or(self.inner.config.default_tax_rate);
        let sql = format!(
            "INSERT INTO {PRODUCTS} AS p (id, sku, name, description, price_minor, currency, \
             tax_rate_bps, stock_on_hand) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8) RETURNING {}",
            product_columns("p")
        );
        let row = self
            .conn()
            .query_one(st(
                &sql,
                vec![
                    Uuid::new_v4().to_string().into(),
                    input.sku.clone().into(),
                    input.name.trim().to_owned().into(),
                    input.description.unwrap_or_default().into(),
                    input.price.amount_minor().into(),
                    input.price.currency().code().into(),
                    i32::try_from(rate.bps()).unwrap_or(0).into(),
                    input.initial_stock.unwrap_or(0).into(),
                ],
            ))
            .await
            .map_err(|error| CommerceError::unique_or_db(error, CommerceError::SkuTaken))?
            .ok_or(CommerceError::Corrupt("product insert returned no row"))?;
        Ok(product_from_row(&row)?.0)
    }

    /// Updates a product. Orders already placed keep their prices.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::Validation`] or [`CommerceError::ProductNotFound`].
    pub async fn update_product(
        &self,
        id: Uuid,
        input: UpdateProduct,
    ) -> Result<Product, CommerceError> {
        input.check(self.inner.config.currency)?;
        let sql = format!(
            "UPDATE {PRODUCTS} AS p SET name = COALESCE($2, p.name), \
             description = COALESCE($3, p.description), price_minor = COALESCE($4, p.price_minor), \
             tax_rate_bps = COALESCE($5, p.tax_rate_bps), active = COALESCE($6, p.active), \
             updated_at = NOW() WHERE p.id = $1::uuid RETURNING {}",
            product_columns("p")
        );
        let row = self
            .conn()
            .query_one(st(
                &sql,
                vec![
                    id.to_string().into(),
                    input.name.map(|name| name.trim().to_owned()).into(),
                    input.description.into(),
                    input.price.map(Money::amount_minor).into(),
                    input
                        .tax_rate
                        .map(|rate| i32::try_from(rate.bps()).unwrap_or(0))
                        .into(),
                    input.active.into(),
                ],
            ))
            .await?
            .ok_or(CommerceError::ProductNotFound)?;
        Ok(product_from_row(&row)?.0)
    }

    /// Adds or removes stock.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::StockBelowReserved`] when the change would leave
    /// less on hand than open orders have reserved.
    pub async fn adjust_stock(
        &self,
        id: Uuid,
        input: AdjustStock,
    ) -> Result<Product, CommerceError> {
        input.check()?;
        let sql = format!(
            "UPDATE {PRODUCTS} AS p SET stock_on_hand = (p.stock_on_hand::bigint + $2::bigint)::int, \
             updated_at = NOW() WHERE p.id = $1::uuid \
             AND p.stock_on_hand::bigint + $2::bigint >= p.stock_reserved \
             AND p.stock_on_hand::bigint + $2::bigint <= $3::bigint RETURNING {}",
            product_columns("p")
        );
        let updated = self
            .conn()
            .query_one(st(
                &sql,
                vec![
                    id.to_string().into(),
                    i64::from(input.delta).into(),
                    i64::from(MAX_STOCK).into(),
                ],
            ))
            .await?;
        let Some(row) = updated else {
            let exists = self
                .conn()
                .query_one(st(
                    &format!("SELECT 1 AS one FROM {PRODUCTS} WHERE id = $1::uuid"),
                    vec![id.to_string().into()],
                ))
                .await?
                .is_some();
            return Err(if !exists {
                CommerceError::ProductNotFound
            } else if input.delta < 0 {
                CommerceError::StockBelowReserved
            } else {
                let mut errors = sefir::ValidationErrors::new();
                errors.push("delta", "range", format!("stock cannot exceed {MAX_STOCK}"));
                CommerceError::Validation(errors)
            });
        };
        tracing::info!(
            product = %id,
            delta = input.delta,
            reason = input.reason.as_deref().unwrap_or(""),
            "stock adjusted"
        );
        Ok(product_from_row(&row)?.0)
    }

    /// Loads a product. With `include_inactive = false`, inactive products are
    /// reported as not found.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::ProductNotFound`].
    pub async fn get_product(
        &self,
        id: Uuid,
        include_inactive: bool,
    ) -> Result<Product, CommerceError> {
        let sql = format!(
            "SELECT {} FROM {PRODUCTS} p WHERE p.id = $1::uuid",
            product_columns("p")
        );
        let row = self
            .conn()
            .query_one(st(&sql, vec![id.to_string().into()]))
            .await?
            .ok_or(CommerceError::ProductNotFound)?;
        let (product, _) = product_from_row(&row)?;
        if !product.active && !include_inactive {
            return Err(CommerceError::ProductNotFound);
        }
        Ok(product)
    }

    /// Lists products, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid `limit` or `cursor`.
    pub async fn list_products(
        &self,
        query: &PageQuery,
        include_inactive: bool,
    ) -> Result<Paged<Product>, CommerceError> {
        let limit = query.resolve_limit()?;
        let cursor = decode_cursor(query)?;
        let mut values = Vec::new();
        let mut sql = format!(
            "SELECT {} FROM {PRODUCTS} p WHERE TRUE",
            product_columns("p")
        );
        if !include_inactive {
            sql.push_str(" AND p.active");
        }
        if let Some(cursor) = &cursor {
            sql.push_str(&cursor_clause("p", &mut values, cursor));
        }
        values.push(Value::from(i64::from(limit) + 1));
        sql.push_str(&format!(
            " ORDER BY p.created_at DESC, p.id DESC LIMIT ${}",
            values.len()
        ));
        let rows = self.conn().query_all(st(&sql, values)).await?;
        let items = rows
            .iter()
            .map(product_from_row)
            .collect::<Result<Vec<_>, _>>()?;
        finish_page(items, limit)
    }

    // -------------------------------------------------------------------- cart

    /// Returns the owner's cart at current prices.
    ///
    /// # Errors
    ///
    /// Returns a [`CommerceError`] on database or arithmetic failure.
    pub async fn cart(&self, owner: &str) -> Result<Cart, CommerceError> {
        self.cart_with(self.conn(), owner).await
    }

    async fn cart_with<C: ConnectionTrait>(
        &self,
        conn: &C,
        owner: &str,
    ) -> Result<Cart, CommerceError> {
        let config = &self.inner.config;
        let sql = format!(
            "SELECT {}, ci.quantity AS cart_quantity FROM {CART} ci \
             JOIN {PRODUCTS} p ON p.id = ci.product_id WHERE ci.owner_id = $1 \
             ORDER BY ci.updated_at, p.id",
            product_columns("p")
        );
        let rows = conn.query_all(st(&sql, vec![owner.into()])).await?;
        let mut lines = Vec::with_capacity(rows.len());
        let mut buyable = Vec::new();
        for row in &rows {
            let (product, _) = product_from_row(row)?;
            let quantity = quantity_from(get(row, "cart_quantity")?)?;
            let amounts = price_line(product.price, quantity, product.tax_rate, config.tax_mode)?;
            let issue = if !product.active {
                Some(LineIssue::Inactive)
            } else if i64::from(product.available) < i64::from(quantity) {
                Some(LineIssue::InsufficientStock)
            } else {
                None
            };
            if issue.is_none() {
                buyable.push(amounts);
            }
            lines.push(CartLine {
                product_id: product.id,
                sku: product.sku,
                name: product.name,
                quantity,
                unit_price: product.price,
                amounts,
                issue,
            });
        }
        Ok(Cart {
            currency: config.currency,
            tax_mode: config.tax_mode,
            lines,
            totals: sum_lines(buyable, config.currency)?,
        })
    }

    /// Sets the quantity of a product in the cart, adding it if needed.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::ProductNotFound`], [`CommerceError::ProductUnavailable`]
    /// or [`CommerceError::CartFull`].
    pub async fn set_quantity(
        &self,
        owner: &str,
        product_id: Uuid,
        quantity: u32,
    ) -> Result<Cart, CommerceError> {
        crate::models::SetQuantity { quantity }.check()?;
        let tx = self.inner.db.begin().await?;
        lock_owner(&tx, owner).await?;
        let product = tx
            .query_one(st(
                &format!("SELECT sku, active FROM {PRODUCTS} WHERE id = $1::uuid"),
                vec![product_id.to_string().into()],
            ))
            .await?
            .ok_or(CommerceError::ProductNotFound)?;
        if !get::<bool>(&product, "active")? {
            return Err(CommerceError::ProductUnavailable(get(&product, "sku")?));
        }
        let others: i64 = tx
            .query_one(st(
                &format!(
                    "SELECT COUNT(*)::bigint AS n FROM {CART} \
                     WHERE owner_id = $1 AND product_id <> $2::uuid"
                ),
                vec![owner.into(), product_id.to_string().into()],
            ))
            .await?
            .map(|row| get(&row, "n"))
            .transpose()?
            .unwrap_or(0);
        if others >= i64::try_from(MAX_CART_LINES).unwrap_or(i64::MAX) {
            return Err(CommerceError::CartFull);
        }
        tx.execute(st(
            &format!(
                "INSERT INTO {CART} (owner_id, product_id, quantity) VALUES ($1, $2::uuid, $3) \
                 ON CONFLICT (owner_id, product_id) \
                 DO UPDATE SET quantity = EXCLUDED.quantity, updated_at = NOW()"
            ),
            vec![
                owner.into(),
                product_id.to_string().into(),
                i32::try_from(quantity).unwrap_or(i32::MAX).into(),
            ],
        ))
        .await?;
        let cart = self.cart_with(&tx, owner).await?;
        tx.commit().await.map_err(CommerceError::from)?;
        Ok(cart)
    }

    /// Removes a product from the cart. Removing an absent product is not an error.
    ///
    /// # Errors
    ///
    /// Returns a [`CommerceError`] on database failure.
    pub async fn remove_item(&self, owner: &str, product_id: Uuid) -> Result<Cart, CommerceError> {
        let tx = self.inner.db.begin().await?;
        lock_owner(&tx, owner).await?;
        tx.execute(st(
            &format!("DELETE FROM {CART} WHERE owner_id = $1 AND product_id = $2::uuid"),
            vec![owner.into(), product_id.to_string().into()],
        ))
        .await?;
        let cart = self.cart_with(&tx, owner).await?;
        tx.commit().await.map_err(CommerceError::from)?;
        Ok(cart)
    }

    /// Empties the cart.
    ///
    /// # Errors
    ///
    /// Returns a [`CommerceError`] on database failure.
    pub async fn clear_cart(&self, owner: &str) -> Result<(), CommerceError> {
        let tx = self.inner.db.begin().await?;
        lock_owner(&tx, owner).await?;
        tx.execute(st(
            &format!("DELETE FROM {CART} WHERE owner_id = $1"),
            vec![owner.into()],
        ))
        .await?;
        tx.commit().await.map_err(CommerceError::from)
    }

    // ---------------------------------------------------------------- checkout

    /// Turns the cart into an order and reserves its stock.
    ///
    /// Prices are snapshotted into the order. Use an `Idempotency-Key` header
    /// (see `App::idempotency`) so a retried request cannot create two orders.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::CartEmpty`], [`CommerceError::ProductUnavailable`]
    /// or [`CommerceError::OutOfStock`].
    pub async fn checkout(
        &self,
        owner: &str,
        request: CheckoutRequest,
    ) -> Result<Order, CommerceError> {
        request.check()?;
        let config = &self.inner.config;
        let tx = self.inner.db.begin().await?;
        lock_owner(&tx, owner).await?;

        let sql = format!(
            "SELECT {}, ci.quantity AS cart_quantity FROM {CART} ci \
             JOIN {PRODUCTS} p ON p.id = ci.product_id WHERE ci.owner_id = $1 \
             ORDER BY p.id FOR UPDATE OF p, ci",
            product_columns("p")
        );
        let rows = tx.query_all(st(&sql, vec![owner.into()])).await?;
        if rows.is_empty() {
            return Err(CommerceError::CartEmpty);
        }

        let mut priced = Vec::with_capacity(rows.len());
        for row in &rows {
            let (product, _) = product_from_row(row)?;
            let quantity = quantity_from(get(row, "cart_quantity")?)?;
            if !product.active || product.price.currency() != config.currency {
                return Err(CommerceError::ProductUnavailable(product.sku));
            }
            if i64::from(product.available) < i64::from(quantity) {
                return Err(CommerceError::OutOfStock(product.sku));
            }
            let amounts = price_line(product.price, quantity, product.tax_rate, config.tax_mode)?;
            priced.push((product, quantity, amounts));
        }
        let totals = sum_lines(
            priced.iter().map(|(_, _, amounts)| *amounts),
            config.currency,
        )?;

        let order_id = Uuid::new_v4();
        let shipping = serde_json::to_string(&request.shipping)
            .map_err(|_| CommerceError::Corrupt("shipping address serialization"))?;
        tx.execute(st(
            &format!(
                "INSERT INTO {ORDERS} (id, number, owner_id, status, currency, tax_inclusive, \
                 net_minor, tax_minor, gross_minor, email, shipping, reservation_expires_at) \
                 VALUES ($1::uuid, 'ORD-' || lpad(nextval('sefir_commerce_order_seq')::text, 8, '0'), \
                 $2, 'pending_payment', $3, $4, $5, $6, $7, $8, $9::jsonb, \
                 NOW() + $10::float8 * INTERVAL '1 second')"
            ),
            vec![
                order_id.to_string().into(),
                owner.into(),
                config.currency.code().into(),
                config.tax_mode.includes_tax().into(),
                totals.net.amount_minor().into(),
                totals.tax.amount_minor().into(),
                totals.gross.amount_minor().into(),
                request.email.trim().to_owned().into(),
                shipping.into(),
                config.reservation_ttl.as_secs_f64().into(),
            ],
        ))
        .await?;

        for (position, (product, quantity, amounts)) in priced.iter().enumerate() {
            let quantity = i32::try_from(*quantity).unwrap_or(i32::MAX);
            tx.execute(st(
                &format!(
                    "INSERT INTO {LINES} (order_id, position, product_id, sku, name, quantity, \
                     unit_price_minor, tax_rate_bps, net_minor, tax_minor, gross_minor) \
                     VALUES ($1::uuid, $2, $3::uuid, $4, $5, $6, $7, $8, $9, $10, $11)"
                ),
                vec![
                    order_id.to_string().into(),
                    i32::try_from(position).unwrap_or(i32::MAX).into(),
                    product.id.to_string().into(),
                    product.sku.clone().into(),
                    product.name.clone().into(),
                    quantity.into(),
                    product.price.amount_minor().into(),
                    i32::try_from(product.tax_rate.bps()).unwrap_or(0).into(),
                    amounts.net.amount_minor().into(),
                    amounts.tax.amount_minor().into(),
                    amounts.gross.amount_minor().into(),
                ],
            ))
            .await?;
            tx.execute(st(
                &format!(
                    "UPDATE {PRODUCTS} SET stock_reserved = stock_reserved + $2, updated_at = NOW() \
                     WHERE id = $1::uuid"
                ),
                vec![product.id.to_string().into(), quantity.into()],
            ))
            .await?;
        }
        tx.execute(st(
            &format!("DELETE FROM {CART} WHERE owner_id = $1"),
            vec![owner.into()],
        ))
        .await?;

        let order = load_order(&tx, order_id, None, false)
            .await?
            .ok_or(CommerceError::Corrupt("order missing after insert"))?;
        tx.commit().await.map_err(CommerceError::from)?;
        Ok(order.order)
    }

    // ------------------------------------------------------------------ orders

    /// Loads an order. Pass `owner = Some(..)` for customer access so other
    /// customers' orders read as not found.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::OrderNotFound`].
    pub async fn get_order(&self, id: Uuid, owner: Option<&str>) -> Result<Order, CommerceError> {
        load_order(self.conn(), id, owner, false)
            .await?
            .map(|loaded| loaded.order)
            .ok_or(CommerceError::OrderNotFound)
    }

    /// Lists orders, newest first. Pass `owner = Some(..)` for customer access.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid `limit` or `cursor`.
    pub async fn list_orders(
        &self,
        query: &OrderListQuery,
        owner: Option<&str>,
    ) -> Result<Paged<OrderSummary>, CommerceError> {
        let page = query.page();
        let limit = page.resolve_limit()?;
        let cursor = decode_cursor(&page)?;
        let mut values: Vec<Value> = Vec::new();
        let mut sql = format!(
            "SELECT {}, (SELECT COALESCE(SUM(l.quantity), 0)::bigint FROM {LINES} l \
             WHERE l.order_id = o.id) AS item_count FROM {ORDERS} o WHERE TRUE",
            order_columns("o")
        );
        if let Some(owner) = owner {
            values.push(owner.into());
            sql.push_str(&format!(" AND o.owner_id = ${}", values.len()));
        }
        if let Some(status) = query.status {
            values.push(status.as_str().into());
            sql.push_str(&format!(" AND o.status = ${}", values.len()));
        }
        if let Some(cursor) = &cursor {
            sql.push_str(&cursor_clause("o", &mut values, cursor));
        }
        values.push(Value::from(i64::from(limit) + 1));
        sql.push_str(&format!(
            " ORDER BY o.created_at DESC, o.id DESC LIMIT ${}",
            values.len()
        ));
        let rows = self.conn().query_all(st(&sql, values)).await?;
        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            let loaded = order_from_row(row)?;
            let count: i64 = get(row, "item_count")?;
            items.push((
                OrderSummary {
                    id: loaded.order.id,
                    number: loaded.order.number,
                    status: loaded.order.status,
                    total: loaded.order.totals.gross,
                    item_count: u32::try_from(count).unwrap_or(u32::MAX),
                    needs_refund: loaded.order.needs_refund,
                    created_at: loaded.order.created_at,
                },
                loaded.key,
            ));
        }
        finish_page(items, limit)
    }

    /// Cancels an unpaid order and releases its stock.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::InvalidTransition`] unless the order is waiting
    /// for payment.
    pub async fn cancel_order(
        &self,
        id: Uuid,
        owner: Option<&str>,
    ) -> Result<Order, CommerceError> {
        let tx = self.inner.db.begin().await?;
        let loaded = load_order(&tx, id, owner, true)
            .await?
            .ok_or(CommerceError::OrderNotFound)?;
        loaded.order.status.transition(OrderStatus::Cancelled)?;
        cancel_locked(&tx, id).await?;
        let order = load_order(&tx, id, None, false)
            .await?
            .ok_or(CommerceError::Corrupt("order vanished"))?;
        tx.commit().await.map_err(CommerceError::from)?;
        Ok(order.order)
    }

    /// Marks a paid order as shipped.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::InvalidTransition`] unless the order is paid.
    pub async fn ship_order(&self, id: Uuid) -> Result<Order, CommerceError> {
        self.advance(id, OrderStatus::Shipped, "shipped_at").await
    }

    /// Marks a shipped order as delivered.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::InvalidTransition`] unless the order is shipped.
    pub async fn deliver_order(&self, id: Uuid) -> Result<Order, CommerceError> {
        self.advance(id, OrderStatus::Delivered, "delivered_at")
            .await
    }

    async fn advance(
        &self,
        id: Uuid,
        next: OrderStatus,
        stamp_column: &'static str,
    ) -> Result<Order, CommerceError> {
        let tx = self.inner.db.begin().await?;
        let loaded = load_order(&tx, id, None, true)
            .await?
            .ok_or(CommerceError::OrderNotFound)?;
        let from = loaded.order.status;
        from.transition(next)?;
        let updated = tx
            .execute(st(
                &format!(
                    "UPDATE {ORDERS} SET status = $2, {stamp_column} = NOW() \
                     WHERE id = $1::uuid AND status = $3"
                ),
                vec![
                    id.to_string().into(),
                    next.as_str().into(),
                    from.as_str().into(),
                ],
            ))
            .await?;
        if updated.rows_affected() != 1 {
            return Err(CommerceError::Corrupt("order status changed under lock"));
        }
        let order = load_order(&tx, id, None, false)
            .await?
            .ok_or(CommerceError::Corrupt("order vanished"))?;
        tx.commit().await.map_err(CommerceError::from)?;
        Ok(order.order)
    }

    // ---------------------------------------------------------------- payments

    /// Starts a payment for an unpaid order and returns what the client needs
    /// to finish it. Earlier unfinished attempts are cancelled.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::OrderNotPayable`], [`CommerceError::OrderExpired`]
    /// or [`CommerceError::Provider`].
    pub async fn start_payment(
        &self,
        id: Uuid,
        owner: &str,
    ) -> Result<PaymentIntentView, CommerceError> {
        let (number, amount) = {
            let tx = self.inner.db.begin().await?;
            let loaded = load_order(&tx, id, Some(owner), true)
                .await?
                .ok_or(CommerceError::OrderNotFound)?;
            ensure_payable(&loaded)?;
            let result = (loaded.order.number.clone(), loaded.order.totals.gross);
            tx.commit().await.map_err(CommerceError::from)?;
            result
        };

        let provider = &self.inner.provider;
        let request = IntentRequest {
            order_id: id.to_string(),
            order_number: number,
            amount,
        };
        let intent = tokio::time::timeout(
            self.inner.config.provider_timeout,
            provider.create_intent(&request),
        )
        .await
        .map_err(|_| CommerceError::Provider(PaymentError::Provider("timed out".to_owned())))?
        .map_err(CommerceError::Provider)?;

        let tx = self.inner.db.begin().await?;
        let loaded = load_order(&tx, id, Some(owner), true)
            .await?
            .ok_or(CommerceError::OrderNotFound)?;
        if let Err(error) = ensure_payable(&loaded) {
            tracing::warn!(
                order = %loaded.order.number,
                provider_ref = %intent.provider_ref,
                "order changed while the payment intent was being created; intent is orphaned"
            );
            return Err(error);
        }
        tx.execute(st(
            &format!(
                "UPDATE {PAYMENTS} SET status = 'cancelled', updated_at = NOW() \
                 WHERE order_id = $1::uuid AND status = 'pending'"
            ),
            vec![id.to_string().into()],
        ))
        .await?;
        let payment_id = Uuid::new_v4();
        tx.execute(st(
            &format!(
                "INSERT INTO {PAYMENTS} (id, order_id, provider, provider_ref, status, \
                 amount_minor, currency) VALUES ($1::uuid, $2::uuid, $3, $4, 'pending', $5, $6)"
            ),
            vec![
                payment_id.to_string().into(),
                id.to_string().into(),
                provider.name().into(),
                intent.provider_ref.clone().into(),
                amount.amount_minor().into(),
                amount.currency().code().into(),
            ],
        ))
        .await?;
        tx.commit().await.map_err(CommerceError::from)?;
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

    /// Authenticates and applies a payment provider webhook.
    ///
    /// Safe to call repeatedly with the same event: duplicates are detected by
    /// event id and change nothing.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::Webhook`] for an unauthenticated or malformed
    /// request and [`CommerceError::PaymentNotFound`] for an unknown payment
    /// (providers retry, which covers the brief window before the payment row
    /// is committed).
    pub async fn handle_webhook(
        &self,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<WebhookOutcome, CommerceError> {
        let provider = &self.inner.provider;
        let event = provider
            .parse_webhook(headers, body, SystemTime::now())
            .map_err(CommerceError::Webhook)?;
        self.apply_event(provider.name(), event).await
    }

    async fn apply_event(
        &self,
        provider: &str,
        event: WebhookEvent,
    ) -> Result<WebhookOutcome, CommerceError> {
        // Find the order first so locks are taken in the order -> payment sequence.
        let found = self
            .conn()
            .query_one(st(
                &format!(
                    "SELECT order_id::text AS order_id FROM {PAYMENTS} \
                     WHERE provider = $1 AND provider_ref = $2"
                ),
                vec![provider.into(), event.provider_ref.clone().into()],
            ))
            .await?
            .ok_or(CommerceError::PaymentNotFound)?;
        let order_id = parse_uuid(&get::<String>(&found, "order_id")?, "payment order id")?;

        let tx = self.inner.db.begin().await?;
        let loaded = load_order(&tx, order_id, None, true)
            .await?
            .ok_or(CommerceError::Corrupt("payment without order"))?;
        let recorded = tx
            .execute(st(
                &format!(
                    "INSERT INTO {EVENTS} (provider, event_id) VALUES ($1, $2) \
                     ON CONFLICT DO NOTHING"
                ),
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
            .ok_or(CommerceError::Corrupt("payment vanished"))?;
        let payment_id = get::<String>(&payment, "id")?;
        let status = PaymentStatus::parse(&get::<String>(&payment, "status")?)
            .ok_or(CommerceError::Corrupt("payment status"))?;
        let expected = Money::new(
            get(&payment, "amount_minor")?,
            parse_currency(&get::<String>(&payment, "currency")?)?,
        );

        let outcome = match event.kind {
            WebhookKind::Failed => {
                if status == PaymentStatus::Pending {
                    set_payment_status(&tx, &payment_id, PaymentStatus::Failed).await?;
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
                } else if event.amount != expected {
                    set_payment_status(&tx, &payment_id, PaymentStatus::RefundRequired).await?;
                    flag_refund(&tx, order_id).await?;
                    WebhookOutcome::RefundRequired
                } else if loaded.order.status == OrderStatus::PendingPayment {
                    commit_stock(&tx, order_id).await?;
                    tx.execute(st(
                        &format!(
                            "UPDATE {ORDERS} SET status = 'paid', paid_at = NOW(), \
                             reservation_expires_at = NULL WHERE id = $1::uuid"
                        ),
                        vec![order_id.to_string().into()],
                    ))
                    .await?;
                    set_payment_status(&tx, &payment_id, PaymentStatus::Succeeded).await?;
                    tx.execute(st(
                        &format!(
                            "UPDATE {PAYMENTS} SET status = 'cancelled', updated_at = NOW() \
                             WHERE order_id = $1::uuid AND status = 'pending' AND id <> $2::uuid"
                        ),
                        vec![order_id.to_string().into(), payment_id.clone().into()],
                    ))
                    .await?;
                    WebhookOutcome::Paid
                } else {
                    set_payment_status(&tx, &payment_id, PaymentStatus::RefundRequired).await?;
                    flag_refund(&tx, order_id).await?;
                    WebhookOutcome::RefundRequired
                }
            }
        };
        tx.commit().await.map_err(CommerceError::from)?;
        if outcome == WebhookOutcome::RefundRequired {
            tracing::warn!(order = %loaded.order.number, "payment received that needs a refund");
        }
        Ok(outcome)
    }

    // ------------------------------------------------------------- maintenance

    /// Cancels unpaid orders whose reservation has lapsed and releases their
    /// stock. Returns how many orders were cancelled.
    ///
    /// # Errors
    ///
    /// Returns a [`CommerceError`] on database failure.
    pub async fn expire_reservations(&self, limit: u32) -> Result<u32, CommerceError> {
        let limit = limit.clamp(1, MAX_EXPIRY_BATCH);
        let candidates = self
            .conn()
            .query_all(st(
                &format!(
                    "SELECT id::text AS id FROM {ORDERS} WHERE status = 'pending_payment' \
                     AND reservation_expires_at <= NOW() ORDER BY reservation_expires_at LIMIT $1"
                ),
                vec![i64::from(limit).into()],
            ))
            .await?;
        let mut cancelled = 0;
        for row in candidates {
            let id = parse_uuid(&get::<String>(&row, "id")?, "order id")?;
            let tx = self.inner.db.begin().await?;
            let Some(loaded) = load_order(&tx, id, None, true).await? else {
                continue;
            };
            if loaded.order.status == OrderStatus::PendingPayment && loaded.expired {
                cancel_locked(&tx, id).await?;
                cancelled += 1;
            }
            tx.commit().await.map_err(CommerceError::from)?;
        }
        if cancelled > 0 {
            tracing::info!(cancelled, "expired unpaid orders");
        }
        Ok(cancelled)
    }

    /// Deletes webhook event records older than `retention` (at least one day).
    ///
    /// Event ids only need to be remembered for as long as a provider may
    /// redeliver an event. Returns how many records were removed.
    ///
    /// # Errors
    ///
    /// Returns a [`CommerceError`] on database failure.
    pub async fn purge_webhook_events(&self, retention: Duration) -> Result<u64, CommerceError> {
        let retention = retention.max(Duration::from_secs(24 * 60 * 60));
        let result = self
            .conn()
            .execute(st(
                &format!(
                    "DELETE FROM {EVENTS} WHERE received_at < NOW() - $1::float8 * INTERVAL '1 second'"
                ),
                vec![retention.as_secs_f64().into()],
            ))
            .await?;
        Ok(result.rows_affected())
    }

    /// Runs [`expire_reservations`](Self::expire_reservations) every `interval`
    /// until the returned handle is aborted.
    pub fn spawn_sweeper(&self, interval: Duration) -> tokio::task::JoinHandle<()> {
        let service = self.clone();
        let interval = interval.max(Duration::from_secs(1));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                if let Err(error) = service.expire_reservations(MAX_EXPIRY_BATCH).await {
                    tracing::warn!(%error, "reservation sweep failed");
                }
                if let Err(error) = service.purge_webhook_events(WEBHOOK_EVENT_RETENTION).await {
                    tracing::warn!(%error, "webhook event cleanup failed");
                }
            }
        })
    }
}

fn ensure_payable(loaded: &LoadedOrder) -> Result<(), CommerceError> {
    if loaded.order.status != OrderStatus::PendingPayment {
        return Err(CommerceError::OrderNotPayable);
    }
    if loaded.expired {
        return Err(CommerceError::OrderExpired);
    }
    Ok(())
}

/// Serializes cart operations and checkout for one owner.
async fn lock_owner<C: ConnectionTrait>(conn: &C, owner: &str) -> Result<(), CommerceError> {
    conn.query_one(st(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
        vec![owner.into()],
    ))
    .await?;
    Ok(())
}

async fn load_order<C: ConnectionTrait>(
    conn: &C,
    id: Uuid,
    owner: Option<&str>,
    lock: bool,
) -> Result<Option<LoadedOrder>, CommerceError> {
    let mut values: Vec<Value> = vec![id.to_string().into()];
    let mut sql = format!(
        "SELECT {} FROM {ORDERS} o WHERE o.id = $1::uuid",
        order_columns("o")
    );
    if let Some(owner) = owner {
        values.push(owner.into());
        sql.push_str(" AND o.owner_id = $2");
    }
    if lock {
        sql.push_str(" FOR UPDATE OF o");
    }
    let Some(row) = conn.query_one(st(&sql, values)).await? else {
        return Ok(None);
    };
    let mut loaded = order_from_row(&row)?;

    let line_rows = conn
        .query_all(st(
            &format!(
                "SELECT product_id::text AS product_id, sku, name, quantity, unit_price_minor, \
                 tax_rate_bps, net_minor, tax_minor, gross_minor FROM {LINES} \
                 WHERE order_id = $1::uuid ORDER BY position"
            ),
            vec![id.to_string().into()],
        ))
        .await?;
    let currency = loaded.order.currency;
    for line in &line_rows {
        loaded.order.lines.push(OrderLine {
            product_id: parse_uuid(&get::<String>(line, "product_id")?, "line product id")?,
            sku: get(line, "sku")?,
            name: get(line, "name")?,
            quantity: quantity_from(get(line, "quantity")?)?,
            unit_price: Money::new(get(line, "unit_price_minor")?, currency),
            tax_rate: rate_from(get(line, "tax_rate_bps")?)?,
            amounts: Amounts {
                net: Money::new(get(line, "net_minor")?, currency),
                tax: Money::new(get(line, "tax_minor")?, currency),
                gross: Money::new(get(line, "gross_minor")?, currency),
            },
        });
    }

    let payment = conn
        .query_one(st(
            &format!(
                "SELECT id::text AS id, provider, status FROM {PAYMENTS} \
                 WHERE order_id = $1::uuid ORDER BY created_at DESC, id DESC LIMIT 1"
            ),
            vec![id.to_string().into()],
        ))
        .await?;
    if let Some(payment) = payment {
        loaded.order.payment = Some(PaymentSummary {
            id: parse_uuid(&get::<String>(&payment, "id")?, "payment id")?,
            provider: get(&payment, "provider")?,
            status: PaymentStatus::parse(&get::<String>(&payment, "status")?)
                .ok_or(CommerceError::Corrupt("payment status"))?,
        });
    }
    Ok(Some(loaded))
}

/// Locks the products of an order in id order.
async fn lock_order_products<C: ConnectionTrait>(
    conn: &C,
    order_id: Uuid,
) -> Result<(), CommerceError> {
    conn.query_all(st(
        &format!(
            "SELECT 1 AS one FROM {PRODUCTS} WHERE id IN \
             (SELECT product_id FROM {LINES} WHERE order_id = $1::uuid) ORDER BY id FOR UPDATE"
        ),
        vec![order_id.to_string().into()],
    ))
    .await?;
    Ok(())
}

async fn commit_stock<C: ConnectionTrait>(conn: &C, order_id: Uuid) -> Result<(), CommerceError> {
    lock_order_products(conn, order_id).await?;
    conn.execute(st(
        &format!(
            "UPDATE {PRODUCTS} p SET stock_on_hand = p.stock_on_hand - l.quantity, \
             stock_reserved = p.stock_reserved - l.quantity, updated_at = NOW() \
             FROM {LINES} l WHERE l.order_id = $1::uuid AND l.product_id = p.id"
        ),
        vec![order_id.to_string().into()],
    ))
    .await?;
    Ok(())
}

/// Cancels a locked, unpaid order: releases stock and cancels open payments.
async fn cancel_locked<C: ConnectionTrait>(conn: &C, order_id: Uuid) -> Result<(), CommerceError> {
    lock_order_products(conn, order_id).await?;
    conn.execute(st(
        &format!(
            "UPDATE {PRODUCTS} p SET stock_reserved = p.stock_reserved - l.quantity, \
             updated_at = NOW() FROM {LINES} l \
             WHERE l.order_id = $1::uuid AND l.product_id = p.id"
        ),
        vec![order_id.to_string().into()],
    ))
    .await?;
    let updated = conn
        .execute(st(
            &format!(
                "UPDATE {ORDERS} SET status = 'cancelled', cancelled_at = NOW(), \
                 reservation_expires_at = NULL WHERE id = $1::uuid AND status = 'pending_payment'"
            ),
            vec![order_id.to_string().into()],
        ))
        .await?;
    if updated.rows_affected() != 1 {
        return Err(CommerceError::Corrupt("order status changed under lock"));
    }
    conn.execute(st(
        &format!(
            "UPDATE {PAYMENTS} SET status = 'cancelled', updated_at = NOW() \
             WHERE order_id = $1::uuid AND status = 'pending'"
        ),
        vec![order_id.to_string().into()],
    ))
    .await?;
    Ok(())
}

async fn set_payment_status<C: ConnectionTrait>(
    conn: &C,
    payment_id: &str,
    status: PaymentStatus,
) -> Result<(), CommerceError> {
    conn.execute(st(
        &format!("UPDATE {PAYMENTS} SET status = $2, updated_at = NOW() WHERE id = $1::uuid"),
        vec![payment_id.into(), status.as_str().into()],
    ))
    .await?;
    Ok(())
}

async fn flag_refund<C: ConnectionTrait>(conn: &C, order_id: Uuid) -> Result<(), CommerceError> {
    conn.execute(st(
        &format!("UPDATE {ORDERS} SET needs_refund = TRUE WHERE id = $1::uuid"),
        vec![order_id.to_string().into()],
    ))
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_use_a_fixed_utc_format() {
        let sql = ts("o.created_at");
        assert!(sql.contains("AT TIME ZONE 'UTC'"));
        assert!(sql.contains("US"));
    }

    #[test]
    fn cursor_clause_numbers_parameters_after_existing_ones() {
        let mut values = vec![Value::from("owner")];
        let clause = cursor_clause(
            "o",
            &mut values,
            &KeyCursor {
                t: 1,
                id: Uuid::nil(),
            },
        );
        assert_eq!(values.len(), 3);
        assert!(clause.contains("$2::float8"));
        assert!(clause.contains("$3::uuid"));
    }

    #[test]
    fn cursors_outside_the_supported_range_are_rejected() {
        for t in [-1, MAX_CURSOR_MICROS + 1, i64::MAX, i64::MIN] {
            let encoded = Cursor::encode(&KeyCursor { t, id: Uuid::nil() }).unwrap();
            let query = PageQuery {
                limit: None,
                cursor: Some(encoded),
            };
            assert!(decode_cursor(&query).is_err(), "{t}");
        }
        let encoded = Cursor::encode(&KeyCursor {
            t: 5,
            id: Uuid::nil(),
        })
        .unwrap();
        let query = PageQuery {
            limit: None,
            cursor: Some(encoded),
        };
        assert_eq!(decode_cursor(&query).unwrap().unwrap().t, 5);
        let garbage = PageQuery {
            limit: None,
            cursor: Some("not-a-cursor".to_owned()),
        };
        assert!(decode_cursor(&garbage).is_err());
    }

    #[test]
    fn pages_hold_exactly_the_limit_and_expose_a_cursor_only_when_more_exist() {
        let key = |n: i64| KeyCursor {
            t: n,
            id: Uuid::nil(),
        };
        let more = finish_page(vec![(1, key(1)), (2, key(2)), (3, key(3))], 2).unwrap();
        assert_eq!(more.items, vec![1, 2]);
        assert!(more.next_cursor.is_some());
        let last = finish_page(vec![(1, key(1)), (2, key(2))], 2).unwrap();
        assert_eq!(last.items.len(), 2);
        assert!(last.next_cursor.is_none());
        let empty: Paged<i32> = finish_page(Vec::new(), 5).unwrap();
        assert!(empty.items.is_empty() && empty.next_cursor.is_none());
    }
}
