//! Type-indexed application state.

use std::any::{Any, TypeId, type_name};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

/// Type-indexed application state shared by every request.
///
/// Values are stored by their concrete type. Register a value with
/// [`crate::State`] on the application builder and extract it in handlers
/// with `State<T>`.
///
/// Cloning `SefirState` is cheap: values are reference counted. Use newtype
/// wrappers when an application needs two values of the same type.
#[derive(Clone, Default)]
pub struct SefirState {
    values: Arc<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>,
}

impl SefirState {
    /// Creates an empty state container.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts (or replaces) a value by its concrete type.
    pub fn insert<T>(&mut self, value: T)
    where
        T: Any + Send + Sync,
    {
        Arc::make_mut(&mut self.values).insert(TypeId::of::<T>(), Arc::new(value));
    }

    /// Returns a clone of the registered value, if present.
    #[must_use]
    pub fn get<T>(&self) -> Option<T>
    where
        T: Clone + Send + Sync + 'static,
    {
        self.values
            .get(&TypeId::of::<T>())
            .and_then(|value| value.downcast_ref::<T>())
            .cloned()
    }

    /// Returns `true` when a value of type `T` is registered.
    #[must_use]
    pub fn contains<T: 'static>(&self) -> bool {
        self.values.contains_key(&TypeId::of::<T>())
    }

    /// Returns the number of registered values.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Returns `true` when no values are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Describes the missing type for server-side diagnostics without exposing
    /// the type name to clients.
    #[doc(hidden)]
    #[must_use]
    pub fn missing_type_name<T: 'static>() -> &'static str {
        type_name::<T>()
    }
}

impl fmt::Debug for SefirState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SefirState")
            .field("registered_values", &self.values.len())
            .finish()
    }
}
