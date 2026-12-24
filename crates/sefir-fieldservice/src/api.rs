//! HTTP routes.
//!
//! Call [`install`] to register the service and every route.
//!
//! | Prefix | Who |
//! |---|---|
//! | `/service/services` | anyone (catalog) |
//! | `/service/requests`, `/service/orders`, `/service/invoices`, `/service/claims` | signed-in customers, for their own records |
//! | `/service/tech/...` | accounts with the technician role, for their own jobs |
//! | `/service/admin/...` | accounts with the admin role |
//! | `/service/webhooks/payments` | the payment provider (signed) |
//!
//! Session-authenticated unsafe requests need the CSRF header like every other
//! Sefir route. Enable `App::idempotency(...)` and send an `Idempotency-Key`
//! header on `POST /service/requests` so a retried request cannot create two
//! work orders.

use axum::body::Bytes;
use http::HeaderMap;
use sefir::prelude::*;
use sefir::routes;
use sefir_commerce::models::PaymentIntentView;
use uuid::Uuid;

use crate::error::FieldServiceError;
use crate::models::{
    AddNote, AdminOrdersQuery, CancelRequest, Claim, CompleteRequest, CreateClaim, CreateInvoice,
    CreateQuote, CreateRequest, CreateReview, CreateService, CreateTechnician, DecideClaim,
    Invoice, ListQuery, LocationView, MyOrdersQuery, Paged, PositionResult, PositionUpdate,
    PrivacyView, ScheduleRequest, ServiceItem, SetPrivacy, SetSharing, SuggestQuery, Suggestion,
    TechJobsQuery, Technician, UpdateService, UpdateTechnician, WebhookAck, WorkOrder,
    WorkOrderSummary,
};
use crate::service::{FieldService, Viewer};
use crate::status::ClaimStatus;

fn require_admin(svc: &FieldService, user: &AuthUser) -> Result<(), FieldServiceError> {
    if user.has_role(&svc.config().admin_role) {
        Ok(())
    } else {
        Err(FieldServiceError::Forbidden)
    }
}

async fn technician_of(svc: &FieldService, user: &AuthUser) -> Result<Uuid, FieldServiceError> {
    if !user.has_role(&svc.config().technician_role) {
        return Err(FieldServiceError::Forbidden);
    }
    svc.technician_for_user(user.subject())
        .await?
        .ok_or(FieldServiceError::Forbidden)
}

fn customer(user: &AuthUser) -> Viewer {
    Viewer::Customer(user.subject().to_owned())
}

/// Registers `service` as application state and mounts every route.
#[must_use]
pub fn install(app: App, service: FieldService) -> App {
    app.state(service).routes(routes![
        list_services,
        get_service,
        create_request,
        my_orders,
        my_order,
        cancel_my_order,
        add_my_note,
        accept_quote,
        reject_quote,
        my_location,
        review_order,
        open_claim,
        my_claims,
        my_claim,
        my_invoice,
        pay_invoice,
        payment_webhook,
        tech_jobs,
        tech_job,
        tech_travel,
        tech_start,
        tech_complete,
        tech_note,
        tech_get_privacy,
        tech_set_privacy,
        tech_set_sharing,
        tech_position,
        admin_list_services,
        admin_create_service,
        admin_update_service,
        admin_list_technicians,
        admin_create_technician,
        admin_get_technician,
        admin_update_technician,
        admin_list_orders,
        admin_get_order,
        admin_cancel_order,
        admin_add_note,
        admin_quote,
        admin_suggest,
        admin_schedule,
        admin_unschedule,
        admin_create_invoice,
        admin_get_invoice,
        admin_void_invoice,
        admin_list_claims,
        admin_accept_claim,
        admin_reject_claim,
    ])
}

// ------------------------------------------------------------------ catalog

#[get(
    "/service/services",
    tag = "catalog",
    summary = "List the services on offer"
)]
async fn list_services(
    State(svc): State<FieldService>,
    Query(query): Query<ListQuery>,
) -> ApiResult<Json<Paged<ServiceItem>>> {
    Ok(Json(svc.list_services(&query.page(), false).await?))
}

#[get("/service/services/{id}", tag = "catalog", summary = "Get a service")]
async fn get_service(
    State(svc): State<FieldService>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ServiceItem>> {
    Ok(Json(svc.get_service(id, false).await?))
}

// ---------------------------------------------------------------- customers

#[post(
    "/service/requests",
    status = 201,
    tag = "requests",
    summary = "Ask for service"
)]
async fn create_request(
    State(svc): State<FieldService>,
    user: AuthUser,
    Json(input): Json<CreateRequest>,
) -> ApiResult<Json<WorkOrder>> {
    Ok(Json(svc.create_request(user.subject(), input).await?))
}

#[get("/service/orders", tag = "orders", summary = "List your work orders")]
async fn my_orders(
    State(svc): State<FieldService>,
    user: AuthUser,
    Query(query): Query<MyOrdersQuery>,
) -> ApiResult<Json<Paged<WorkOrderSummary>>> {
    Ok(Json(svc.list_my_orders(user.subject(), &query).await?))
}

#[get(
    "/service/orders/{id}",
    tag = "orders",
    summary = "Get one of your work orders"
)]
async fn my_order(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<WorkOrder>> {
    Ok(Json(svc.get_order(id, &customer(&user)).await?))
}

#[post(
    "/service/orders/{id}/cancel",
    tag = "orders",
    summary = "Cancel a work order that has not started"
)]
async fn cancel_my_order(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<CancelRequest>,
) -> ApiResult<Json<WorkOrder>> {
    Ok(Json(svc.cancel_order(id, &customer(&user), input).await?))
}

#[post("/service/orders/{id}/notes", tag = "orders", summary = "Add a note")]
async fn add_my_note(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<AddNote>,
) -> ApiResult<Json<WorkOrder>> {
    Ok(Json(
        svc.add_note(id, &customer(&user), user.subject(), input)
            .await?,
    ))
}

#[post(
    "/service/orders/{id}/quote/accept",
    tag = "quotes",
    summary = "Accept the quote"
)]
async fn accept_quote(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<WorkOrder>> {
    Ok(Json(svc.accept_quote(id, user.subject()).await?))
}

#[post(
    "/service/orders/{id}/quote/reject",
    tag = "quotes",
    summary = "Reject the quote"
)]
async fn reject_quote(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<WorkOrder>> {
    Ok(Json(svc.reject_quote(id, user.subject()).await?))
}

#[get(
    "/service/orders/{id}/location",
    tag = "location",
    summary = "See your technician's position when they allow it"
)]
async fn my_location(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<LocationView>> {
    Ok(Json(svc.customer_location(id, user.subject()).await?))
}

#[post(
    "/service/orders/{id}/review",
    status = 201,
    tag = "reviews",
    summary = "Rate a finished visit"
)]
async fn review_order(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<CreateReview>,
) -> ApiResult<Json<WorkOrder>> {
    Ok(Json(svc.create_review(id, user.subject(), input).await?))
}

#[post(
    "/service/orders/{id}/claims",
    status = 201,
    tag = "warranty",
    summary = "Open a warranty claim"
)]
async fn open_claim(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<CreateClaim>,
) -> ApiResult<Json<Claim>> {
    Ok(Json(svc.create_claim(id, user.subject(), input).await?))
}

#[get(
    "/service/claims",
    tag = "warranty",
    summary = "List your warranty claims"
)]
async fn my_claims(
    State(svc): State<FieldService>,
    user: AuthUser,
    Query(query): Query<ListQuery>,
) -> ApiResult<Json<Paged<Claim>>> {
    Ok(Json(
        svc.list_claims(&customer(&user), None, &query.page())
            .await?,
    ))
}

#[get(
    "/service/claims/{id}",
    tag = "warranty",
    summary = "Get one of your claims"
)]
async fn my_claim(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Claim>> {
    Ok(Json(svc.get_claim(id, &customer(&user)).await?))
}

#[get(
    "/service/invoices/{id}",
    tag = "billing",
    summary = "Get one of your invoices"
)]
async fn my_invoice(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Invoice>> {
    Ok(Json(svc.get_invoice(id, &customer(&user)).await?))
}

#[post(
    "/service/invoices/{id}/pay",
    tag = "billing",
    summary = "Start a payment for an invoice"
)]
async fn pay_invoice(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<PaymentIntentView>> {
    Ok(Json(svc.start_payment(id, user.subject()).await?))
}

#[post(
    "/service/webhooks/payments",
    body_limit = 65536,
    tag = "billing",
    summary = "Payment provider webhook"
)]
async fn payment_webhook(
    State(svc): State<FieldService>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<WebhookAck>> {
    let outcome = svc.handle_webhook(&headers, &body).await?;
    Ok(Json(WebhookAck {
        status: outcome.as_str().to_owned(),
    }))
}

// -------------------------------------------------------------- technicians

#[get("/service/tech/jobs", tag = "technician", summary = "List your jobs")]
async fn tech_jobs(
    State(svc): State<FieldService>,
    user: AuthUser,
    Query(query): Query<TechJobsQuery>,
) -> ApiResult<Json<Paged<WorkOrderSummary>>> {
    let id = technician_of(&svc, &user).await?;
    Ok(Json(svc.list_jobs(id, &query).await?))
}

#[get(
    "/service/tech/jobs/{id}",
    tag = "technician",
    summary = "Get one of your jobs"
)]
async fn tech_job(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<WorkOrder>> {
    let tech = technician_of(&svc, &user).await?;
    Ok(Json(svc.get_order(id, &Viewer::Technician(tech)).await?))
}

#[post(
    "/service/tech/jobs/{id}/travel",
    tag = "technician",
    summary = "Set off for a job"
)]
async fn tech_travel(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<WorkOrder>> {
    let tech = technician_of(&svc, &user).await?;
    Ok(Json(svc.start_travel(id, tech).await?))
}

#[post(
    "/service/tech/jobs/{id}/start",
    tag = "technician",
    summary = "Start work on site"
)]
async fn tech_start(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<WorkOrder>> {
    let tech = technician_of(&svc, &user).await?;
    Ok(Json(svc.start_work(id, tech).await?))
}

#[post(
    "/service/tech/jobs/{id}/complete",
    tag = "technician",
    summary = "Finish a job"
)]
async fn tech_complete(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<CompleteRequest>,
) -> ApiResult<Json<WorkOrder>> {
    let tech = technician_of(&svc, &user).await?;
    Ok(Json(svc.complete_work(id, tech, input).await?))
}

#[post(
    "/service/tech/jobs/{id}/notes",
    tag = "technician",
    summary = "Add a note to a job"
)]
async fn tech_note(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<AddNote>,
) -> ApiResult<Json<WorkOrder>> {
    let tech = technician_of(&svc, &user).await?;
    Ok(Json(
        svc.add_note(id, &Viewer::Technician(tech), user.subject(), input)
            .await?,
    ))
}

#[get(
    "/service/tech/privacy",
    tag = "location",
    summary = "Read your location sharing settings"
)]
async fn tech_get_privacy(
    State(svc): State<FieldService>,
    user: AuthUser,
) -> ApiResult<Json<PrivacyView>> {
    let tech = technician_of(&svc, &user).await?;
    Ok(Json(svc.get_privacy(tech).await?))
}

#[put(
    "/service/tech/privacy",
    tag = "location",
    summary = "Allow sharing per job, or block it for every job"
)]
async fn tech_set_privacy(
    State(svc): State<FieldService>,
    user: AuthUser,
    Json(input): Json<SetPrivacy>,
) -> ApiResult<Json<PrivacyView>> {
    let tech = technician_of(&svc, &user).await?;
    Ok(Json(svc.set_privacy(tech, input).await?))
}

#[put(
    "/service/tech/jobs/{id}/sharing",
    tag = "location",
    summary = "Allow or withdraw location sharing for one job"
)]
async fn tech_set_sharing(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<SetSharing>,
) -> ApiResult<Json<PrivacyView>> {
    let tech = technician_of(&svc, &user).await?;
    Ok(Json(svc.set_sharing(id, tech, input).await?))
}

#[post(
    "/service/tech/position",
    tag = "location",
    summary = "Report your position"
)]
async fn tech_position(
    State(svc): State<FieldService>,
    user: AuthUser,
    Json(input): Json<PositionUpdate>,
) -> ApiResult<Json<PositionResult>> {
    let tech = technician_of(&svc, &user).await?;
    Ok(Json(svc.report_position(tech, input).await?))
}

// -------------------------------------------------------------------- admin

#[get(
    "/service/admin/services",
    tag = "admin",
    summary = "List every service"
)]
async fn admin_list_services(
    State(svc): State<FieldService>,
    user: AuthUser,
    Query(query): Query<ListQuery>,
) -> ApiResult<Json<Paged<ServiceItem>>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.list_services(&query.page(), true).await?))
}

#[post(
    "/service/admin/services",
    status = 201,
    tag = "admin",
    summary = "Create a service"
)]
async fn admin_create_service(
    State(svc): State<FieldService>,
    user: AuthUser,
    Json(input): Json<CreateService>,
) -> ApiResult<Json<ServiceItem>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.create_service(input).await?))
}

#[patch(
    "/service/admin/services/{id}",
    tag = "admin",
    summary = "Update a service"
)]
async fn admin_update_service(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<UpdateService>,
) -> ApiResult<Json<ServiceItem>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.update_service(id, input).await?))
}

#[get(
    "/service/admin/technicians",
    tag = "admin",
    summary = "List technicians"
)]
async fn admin_list_technicians(
    State(svc): State<FieldService>,
    user: AuthUser,
    Query(query): Query<ListQuery>,
) -> ApiResult<Json<Paged<Technician>>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.list_technicians(&query.page()).await?))
}

#[post(
    "/service/admin/technicians",
    status = 201,
    tag = "admin",
    summary = "Create a technician"
)]
async fn admin_create_technician(
    State(svc): State<FieldService>,
    user: AuthUser,
    Json(input): Json<CreateTechnician>,
) -> ApiResult<Json<Technician>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.create_technician(input).await?))
}

#[get(
    "/service/admin/technicians/{id}",
    tag = "admin",
    summary = "Get a technician"
)]
async fn admin_get_technician(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Technician>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.get_technician(id).await?))
}

#[patch(
    "/service/admin/technicians/{id}",
    tag = "admin",
    summary = "Update a technician"
)]
async fn admin_update_technician(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<UpdateTechnician>,
) -> ApiResult<Json<Technician>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.update_technician(id, input).await?))
}

#[get(
    "/service/admin/orders",
    tag = "admin",
    summary = "List every work order"
)]
async fn admin_list_orders(
    State(svc): State<FieldService>,
    user: AuthUser,
    Query(query): Query<AdminOrdersQuery>,
) -> ApiResult<Json<Paged<WorkOrderSummary>>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.list_all_orders(&query).await?))
}

#[get(
    "/service/admin/orders/{id}",
    tag = "admin",
    summary = "Get any work order"
)]
async fn admin_get_order(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<WorkOrder>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.get_order(id, &Viewer::Admin).await?))
}

#[post(
    "/service/admin/orders/{id}/cancel",
    tag = "admin",
    summary = "Cancel a work order"
)]
async fn admin_cancel_order(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<CancelRequest>,
) -> ApiResult<Json<WorkOrder>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.cancel_order(id, &Viewer::Admin, input).await?))
}

#[post(
    "/service/admin/orders/{id}/notes",
    tag = "admin",
    summary = "Add a note to a work order"
)]
async fn admin_add_note(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<AddNote>,
) -> ApiResult<Json<WorkOrder>> {
    require_admin(&svc, &user)?;
    Ok(Json(
        svc.add_note(id, &Viewer::Admin, user.subject(), input)
            .await?,
    ))
}

#[post(
    "/service/admin/orders/{id}/quote",
    status = 201,
    tag = "admin",
    summary = "Send a quote"
)]
async fn admin_quote(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<CreateQuote>,
) -> ApiResult<Json<WorkOrder>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.create_quote(id, input).await?))
}

#[get(
    "/service/admin/orders/{id}/suggestions",
    tag = "admin",
    summary = "Rank technicians for a work order"
)]
async fn admin_suggest(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Query(query): Query<SuggestQuery>,
) -> ApiResult<Json<Vec<Suggestion>>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.suggest_technicians(id, query).await?))
}

#[post(
    "/service/admin/orders/{id}/schedule",
    tag = "admin",
    summary = "Book a technician"
)]
async fn admin_schedule(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<ScheduleRequest>,
) -> ApiResult<Json<WorkOrder>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.schedule_order(id, input).await?))
}

#[post(
    "/service/admin/orders/{id}/unschedule",
    tag = "admin",
    summary = "Release a booking"
)]
async fn admin_unschedule(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<WorkOrder>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.unschedule_order(id).await?))
}

#[post(
    "/service/admin/orders/{id}/invoice",
    status = 201,
    tag = "admin",
    summary = "Invoice completed work"
)]
async fn admin_create_invoice(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<CreateInvoice>,
) -> ApiResult<Json<Invoice>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.create_invoice(id, input).await?))
}

#[get(
    "/service/admin/invoices/{id}",
    tag = "admin",
    summary = "Get any invoice"
)]
async fn admin_get_invoice(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Invoice>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.get_invoice(id, &Viewer::Admin).await?))
}

#[post(
    "/service/admin/invoices/{id}/void",
    tag = "admin",
    summary = "Void an unpaid invoice"
)]
async fn admin_void_invoice(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Invoice>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.void_invoice(id).await?))
}

#[get(
    "/service/admin/claims",
    tag = "admin",
    summary = "List warranty claims"
)]
async fn admin_list_claims(
    State(svc): State<FieldService>,
    user: AuthUser,
    Query(query): Query<ListQuery>,
) -> ApiResult<Json<Paged<Claim>>> {
    require_admin(&svc, &user)?;
    Ok(Json(
        svc.list_claims(&Viewer::Admin, Some(ClaimStatus::Open), &query.page())
            .await?,
    ))
}

#[post(
    "/service/admin/claims/{id}/accept",
    tag = "admin",
    summary = "Accept a claim and create a follow-up visit"
)]
async fn admin_accept_claim(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<DecideClaim>,
) -> ApiResult<Json<Claim>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.accept_claim(id, input).await?))
}

#[post(
    "/service/admin/claims/{id}/reject",
    tag = "admin",
    summary = "Reject a claim"
)]
async fn admin_reject_claim(
    State(svc): State<FieldService>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(input): Json<DecideClaim>,
) -> ApiResult<Json<Claim>> {
    require_admin(&svc, &user)?;
    Ok(Json(svc.reject_claim(id, input).await?))
}
