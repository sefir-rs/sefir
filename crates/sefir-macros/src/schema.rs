use proc_macro2::TokenStream;
use quote::quote;
use syn::DeriveInput;

use crate::common;

pub(crate) fn derive(input: TokenStream) -> TokenStream {
    let input = match syn::parse2::<DeriveInput>(input) {
        Ok(input) => input,
        Err(error) => return error.to_compile_error(),
    };
    match expand(&input) {
        Ok(tokens) => tokens,
        Err(error) => error.to_compile_error(),
    }
}

fn opt_usize(value: Option<usize>) -> TokenStream {
    match value {
        Some(value) => {
            let literal = common::usize_token(value);
            quote! { ::std::option::Option::Some(#literal) }
        }
        None => quote! { ::std::option::Option::None },
    }
}

fn opt_f64(value: Option<f64>) -> TokenStream {
    match value {
        Some(value) => {
            let literal = common::f64_token(value);
            quote! { ::std::option::Option::Some(#literal) }
        }
        None => quote! { ::std::option::Option::None },
    }
}

fn expand(input: &DeriveInput) -> syn::Result<TokenStream> {
    let ident = &input.ident;
    let container = common::container_serde(&input.attrs);
    let fields = common::named_fields(input)?;
    let mut statements = Vec::new();

    for field in fields {
        let Some(field_ident) = field.ident.as_ref() else {
            continue;
        };
        let rules = common::parse_field_rules(&field.attrs)?;
        let serde = common::field_serde(&field.attrs);
        if rules.skip || serde.skip {
            continue;
        }
        let ty = &field.ty;
        let json_name = common::field_json_name(field_ident, &serde, container.rename_all);
        let mut transforms = Vec::new();

        if rules.has_length() {
            if common::is_string_like(ty) {
                let min = opt_usize(rules.length_min);
                let max = opt_usize(rules.length_max);
                transforms.push(quote! {
                    ::sefir::__private::core::schema::with_string_length(__sefir_prop, #min, #max)
                });
            } else if common::is_vec_like(ty) {
                let min = opt_usize(rules.length_min);
                let max = opt_usize(rules.length_max);
                transforms.push(quote! {
                    ::sefir::__private::core::schema::with_item_length(__sefir_prop, #min, #max)
                });
            } else {
                return Err(syn::Error::new_spanned(
                    ty,
                    "`length` schema generation requires a String, Vec, or Option of one of those types",
                ));
            }
        }

        if rules.email {
            if !common::is_string_like(ty) {
                return Err(syn::Error::new_spanned(
                    ty,
                    "`email` schema generation requires a String or Option<String> field",
                ));
            }
            transforms.push(quote! {
                ::sefir::__private::core::schema::with_email_format(__sefir_prop)
            });
        }

        if rules.has_range() {
            if !common::is_numeric_like(ty) {
                return Err(syn::Error::new_spanned(
                    ty,
                    "`range` schema generation requires a numeric type or Option of one",
                ));
            }
            let min = opt_f64(rules.range_min);
            let max = opt_f64(rules.range_max);
            transforms.push(quote! {
                ::sefir::__private::core::schema::with_number_range(__sefir_prop, #min, #max)
            });
        }

        let description = match common::doc_description(&field.attrs) {
            Some(description) => quote! { ::std::option::Option::Some(#description) },
            None => quote! { ::std::option::Option::None },
        };

        let required_statement = if serde.default {
            quote! {}
        } else {
            quote! {
                if !<#ty as ::sefir::__private::core::Schema>::is_optional() {
                    __sefir_required.push(::std::string::String::from(#json_name));
                }
            }
        };

        statements.push(quote! {
            {
                let mut __sefir_prop = <#ty as ::sefir::__private::core::Schema>::schema();
                #(__sefir_prop = #transforms;)*
                let __sefir_prop = ::sefir::__private::core::schema::with_description(
                    __sefir_prop,
                    #description,
                );
                __sefir_properties.push((::std::string::String::from(#json_name), __sefir_prop));
                #required_statement
            }
        });
    }

    let deny_unknown_fields = container.deny_unknown_fields;

    Ok(quote! {
        impl ::sefir::__private::core::Schema for #ident {
            fn schema() -> ::sefir::__private::core::Value {
                let mut __sefir_properties = ::std::vec::Vec::new();
                let mut __sefir_required = ::std::vec::Vec::new();
                #(#statements)*
                ::sefir::__private::core::schema::object_schema(
                    __sefir_properties,
                    __sefir_required,
                    #deny_unknown_fields,
                )
            }
        }
    })
}
