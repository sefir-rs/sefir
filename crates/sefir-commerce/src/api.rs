//! HTTP routes.
//!
//! Call [`install`] to register the service and every route:
//!
//! | Route | Who |
//! |---|---|
//! | `GET /shop/products`, `GET /shop/products/{id}` | anyone |
//! | `GET/DELETE /shop/cart`, `PUT/DELETE /shop/cart/items/{product_id}` | signed-in customer |
//! | `POST /shop/checkout` | signed-in customer |
//! | `GET /shop/orders`, `GET /shop/orders/{id}`, `POST /shop/orders/{id}/cancel`, `POST /shop/orders/{id}/pay` | the order's owner |
//! | `POST /shop/webhooks/payments` | the payment provider (signature) |
//! | `/shop/admin/...` | users with the admin role |
//!
//! Session-authenticated unsafe requests need the CSRF header like every other
//! Sefir route. Enable `App::idempotency(...)` and send an `Idempotency-Key`
//! header on `POST /shop/checkout` so a retried request returns the original
//! order instead of a second one.

use axum::body::Bytes;
use http::HeaderMap;
use sefir::prelude::*;
use sefir::routes;
use uuid::Uuid;

use crate::error::CommerceError;
use crate::models::{
    AdjustStock, Cart, CheckoutRequest, CreateProduct, ListQuery, Order, OrderListQuery,
    OrderSummary, Paged, PaymentIntentView, Product, PublicProduct, SetQuantity, UpdateProduct,
    WebhookAck,
};
use crate::service::CommerceService;

/// Largest accepted webhook body.
const WEBHOOK_BODY_LIMIT: usize = 64 * 1024;

fn require_admin(shop: &CommerceService, user: &AuthUser) -> Result<(), CommerceError> {
    if user.has_role(&shop.config().admin_role) {
        Ok(())
    } else {
        Err(CommerceError::Forbidden)
    }
}

/// Registers `shop` as application state and mounts every route.
#[must_use]
pub fn install(app: App, shop: CommerceService) -> App {
    app.state(shop).routes(routes![
        list_products,
        get_product,
        get_cart,
        set_cart_item,
        remove_cart_item,
        clear_cart,
        checkout,
        list_orders,
        get_order,
        cancel_order,
        pay_order,
        payment_webhook,
        admin_list_products,
        admin_create_product,
        admin_get_product,
        admin_update_product,
        admin_adjust_stock,
        admin_list_orders,
        admin_get_order,
        admin_cancel_order,
        admin_ship_order,
        admin_deliver_order,
    ])
}

#[get("/shop/products", tag = "shop", summary = "List products")]
async fn list_products(
    State(shop): State<CommerceService>,
    Query(query): Query<ListQuery>,
) -> ApiResult<Json<Paged<PublicProduct>>> {
    let page = shop.list_products(&query.page(), false).await?;
    Ok(Json(Paged {
        items: page.items.iter().map(PublicProduct::from).collect(),
        next_cursor: page.next_cursor,
    }))
}

#[get("/shop/products/{id}", tag = "shop", summary = "Get a product")]
async fn get_product(
    State(shop): State<CommerceService>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<PublicProduct>> {
    let product = shop.get_product(id, false).await?;
    Ok(Json(PublicProduct::from(&product)))
}

#[get("/shop/cart", tag = "cart", summary = "Show the cart")]
async fn get_cart(State(shop): State<CommerceService>, user: AuthUser) -> ApiResult<Json<Cart>> {
    Ok(Json(shop.cart(user.subject()).await?))
}

#[put(
    "/shop/cart/items/{product_id}",
    tag = "cart",
    summary = "Set a product quantity in the cart"
)]
async fn set_cart_item(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Path(product_id): Path<Uuid>,
    Json(input): Json<SetQuantity>,
) -> ApiResult<Json<Cart>> {
    Ok(Json(
        shop.set_quantity(user.subject(), product_id, input.quantity)
            .await?,
    ))
}

#[delete(
    "/shop/cart/items/{product_id}",
    tag = "cart",
    summary = "Remove a product from the cart"
)]
async fn remove_cart_item(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Path(product_id): Path<Uuid>,
) -> ApiResult<Json<Cart>> {
    Ok(Json(shop.remove_item(user.subject(), product_id).await?))
}

#[delete("/shop/cart", status = 204, tag = "cart", summary = "Empty the cart")]
async fn clear_cart(State(shop): State<CommerceService>, user: AuthUser) -> ApiResult<NoContent> {
    shop.clear_cart(user.subject()).await?;
    Ok(NoContent)
}

#[post(
    "/shop/checkout",
    status = 201,
    tag = "orders",
    summary = "Turn the cart into an order and reserve stock"
)]
async fn checkout(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Json(input): Json<CheckoutRequest>,
) -> ApiResult<Json<Order>> {
    Ok(Json(shop.checkout(user.subject(), input).await?))
}

#[get("/shop/orders", tag = "orders", summary = "List your orders")]
async fn list_orders(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Query(query): Query<OrderListQuery>,
) -> ApiResult<Json<Paged<OrderSummary>>> {
    Ok(Json(shop.list_orders(&query, Some(user.subject())).await?))
}

#[get(
    "/shop/orders/{id}",
    tag = "orders",
    summary = "Get one of your orders"
)]
async fn get_order(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Order>> {
    Ok(Json(shop.get_order(id, Some(user.subject())).await?))
}

#[post(
    "/shop/orders/{id}/cancel",
    tag = "orders",
    summary = "Cancel an unpaid order"
)]
async fn cancel_order(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Order>> {
    Ok(Json(shop.cancel_order(id, Some(user.subject())).await?))
}

#[post(
    "/shop/orders/{id}/pay",
    tag = "payments",
    summary = "Start a payment for an unpaid order"
)]
async fn pay_order(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<PaymentIntentView>> {
    Ok(Json(shop.start_payment(id, user.subject()).await?))
}

#[post(
    "/shop/webhooks/payments",
    body_limit = 65536,
    tag = "payments",
    summary = "Payment provider webhook"
)]
async fn payment_webhook(
    State(shop): State<CommerceService>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<WebhookAck>> {
    debug_assert!(body.len() <= WEBHOOK_BODY_LIMIT || cfg!(test));
    let outcome = shop.handle_webhook(&headers, &body).await?;
    Ok(Json(WebhookAck {
        status: outcome.as_str().to_owned(),
    }))
}

#[get(
    "/shop/admin/products",
    tag = "admin",
    summary = "List all products including inactive ones"
)]
async fn admin_list_products(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Query(query): Query<ListQuery>,
) -> ApiResult<Json<Paged<Product>>> {
    require_admin(&shop, &user)?;
    Ok(Json(shop.list_products(&query.page(), true).await?))
}

#[post(
    "/shop/admin/products",
    status = 201,
    tag = "admin",
    summary = "Create a product"
)]
async fn admin_create_product(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Json(input): Json<CreateProduct>,
) -> ApiResult<Json<Product>> {
    require_admin(&shop, &user)?;
    Ok(Json(shop.create_product(input).await?))
}

#[get("/shop/admin/products/{id}", tag = "admin", summary = "Get a product")]
async fn admin_get_product(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Product>> {
    require_admin(&shop, &user)?;
    Ok(Json(shop.get_product(id, true).await?))
}

#[patch(
    "/shop/admin/products/{id}",
    tag = "admin",
    summary = "Update a product"
)]
async fn admin_update_product(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<UpdateProduct>,
) -> ApiResult<Json<Product>> {
    require_admin(&shop, &user)?;
    Ok(Json(shop.update_product(id, input).await?))
}

#[post(
    "/shop/admin/products/{id}/stock",
    tag = "admin",
    summary = "Add or remove stock"
)]
async fn admin_adjust_stock(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<AdjustStock>,
) -> ApiResult<Json<Product>> {
    require_admin(&shop, &user)?;
    Ok(Json(shop.adjust_stock(id, input).await?))
}

#[get("/shop/admin/orders", tag = "admin", summary = "List every order")]
async fn admin_list_orders(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Query(query): Query<OrderListQuery>,
) -> ApiResult<Json<Paged<OrderSummary>>> {
    require_admin(&shop, &user)?;
    Ok(Json(shop.list_orders(&query, None).await?))
}

#[get("/shop/admin/orders/{id}", tag = "admin", summary = "Get any order")]
async fn admin_get_order(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Order>> {
    require_admin(&shop, &user)?;
    Ok(Json(shop.get_order(id, None).await?))
}

#[post(
    "/shop/admin/orders/{id}/cancel",
    tag = "admin",
    summary = "Cancel an unpaid order"
)]
async fn admin_cancel_order(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Order>> {
    require_admin(&shop, &user)?;
    Ok(Json(shop.cancel_order(id, None).await?))
}

#[post(
    "/shop/admin/orders/{id}/ship",
    tag = "admin",
    summary = "Mark a paid order as shipped"
)]
async fn admin_ship_order(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Order>> {
    require_admin(&shop, &user)?;
    Ok(Json(shop.ship_order(id).await?))
}

#[post(
    "/shop/admin/orders/{id}/deliver",
    tag = "admin",
    summary = "Mark a shipped order as delivered"
)]
async fn admin_deliver_order(
    State(shop): State<CommerceService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Order>> {
    require_admin(&shop, &user)?;
    Ok(Json(shop.deliver_order(id).await?))
}
