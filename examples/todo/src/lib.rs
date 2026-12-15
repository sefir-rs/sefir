//! In-memory Todo API used as the end-to-end Sefir v0.1 example.
//!
//! The example demonstrates typed JSON extraction, derived validation and
//! OpenAPI schemas from the same constraints, Problem Details errors, typed
//! application state, query validation, a `204` response, and `/docs`.

use std::collections::BTreeMap;
use std::sync::Arc;

use sefir::prelude::*;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

/// A todo item returned by the API.
#[derive(Debug, Clone, Serialize, Deserialize, Schema)]
pub struct Todo {
    /// Server-generated identifier.
    pub id: Uuid,
    /// Human-readable title.
    pub title: String,
    /// Whether the item is complete.
    pub completed: bool,
}

/// Request body for creating a todo.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct CreateTodo {
    /// Title of the todo item (1–140 characters).
    #[validate(length(min = 1, max = 140))]
    pub title: String,
}

/// Request body for partially updating a todo.
///
/// Omitted fields are left unchanged. At least one field should normally be
/// supplied; this is a business rule an application would enforce explicitly.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct UpdateTodo {
    /// Replacement title (1–140 characters).
    #[validate(length(min = 1, max = 140))]
    pub title: Option<String>,
    /// New completion state.
    pub completed: Option<bool>,
}

/// Query parameters for listing todos.
#[derive(Debug, Clone, Default, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    /// Filter by completion state; omit to return every todo.
    pub completed: Option<bool>,
}

#[derive(Clone, Default)]
struct Db {
    todos: Arc<RwLock<BTreeMap<Uuid, Todo>>>,
}

#[get("/todos", tag = "todos", summary = "List todos")]
async fn list_todos(
    State(db): State<Db>,
    Query(filter): Query<ListQuery>,
) -> ApiResult<Json<Vec<Todo>>> {
    let todos = db.todos.read().await;
    let items = todos
        .values()
        .filter(|todo| {
            filter
                .completed
                .is_none_or(|completed| todo.completed == completed)
        })
        .cloned()
        .collect();
    Ok(Json(items))
}

#[post(
    "/todos",
    status = 201,
    tag = "todos",
    summary = "Create a todo",
    description = "Creates a todo item after the body passes validation."
)]
async fn create_todo(
    State(db): State<Db>,
    Validated(Json(input)): Validated<Json<CreateTodo>>,
) -> ApiResult<Json<Todo>> {
    let todo = Todo {
        id: Uuid::new_v4(),
        title: input.title,
        completed: false,
    };
    db.todos.write().await.insert(todo.id, todo.clone());
    Ok(Json(todo))
}

#[get("/todos/{id}", tag = "todos", summary = "Get a todo")]
async fn get_todo(State(db): State<Db>, Path(id): Path<Uuid>) -> ApiResult<Json<Todo>> {
    let todos = db.todos.read().await;
    let todo = todos
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::not_found("Todo not found"))?;
    Ok(Json(todo))
}

#[put("/todos/{id}", tag = "todos", summary = "Update a todo")]
async fn update_todo(
    State(db): State<Db>,
    Path(id): Path<Uuid>,
    Validated(Json(input)): Validated<Json<UpdateTodo>>,
) -> ApiResult<Json<Todo>> {
    let mut todos = db.todos.write().await;
    let todo = todos
        .get_mut(&id)
        .ok_or_else(|| ApiError::not_found("Todo not found"))?;
    if let Some(title) = input.title {
        todo.title = title;
    }
    if let Some(completed) = input.completed {
        todo.completed = completed;
    }
    Ok(Json(todo.clone()))
}

#[delete("/todos/{id}", status = 204, tag = "todos", summary = "Delete a todo")]
async fn delete_todo(State(db): State<Db>, Path(id): Path<Uuid>) -> ApiResult<NoContent> {
    if db.todos.write().await.remove(&id).is_none() {
        return Err(ApiError::not_found("Todo not found"));
    }
    Ok(NoContent)
}

/// Builds the Todo application with its state, routes, and documentation.
#[must_use]
pub fn app() -> App {
    App::new()
        .state(Db::default())
        .routes(routes![
            list_todos,
            create_todo,
            get_todo,
            update_todo,
            delete_todo
        ])
        .openapi("Sefir Todo API", "0.1.0")
        .openapi_description(
            "In-memory CRUD example showing validation, Problem Details and automatic OpenAPI 3.1.",
        )
        .docs("/docs")
}
