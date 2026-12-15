use proc_macro2::TokenStream;
use quote::{format_ident, quote};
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

fn expand(input: &DeriveInput) -> syn::Result<TokenStream> {
    let ident = &input.ident;
    let container = common::container_serde(&input.attrs);
    let fields = common::named_fields(input)?;
    let mut checks = Vec::new();

    for (index, field) in fields.iter().enumerate() {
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
        let path_var = format_ident!("__sefir_path_{index}");
        let mut statements = Vec::new();

        statements.push(quote! {
            let #path_var = ::sefir::__private::core::validate::join_path(__sefir_path, #json_name);
            <#ty as ::sefir::__private::core::Validate>::validate(
                &self.#field_ident,
                &#path_var,
                __sefir_errors,
            );
        });

        if rules.email {
            if !common::is_string_like(ty) {
                return Err(syn::Error::new_spanned(
                    ty,
                    "`email` validation requires a String or Option<String> field",
                ));
            }
            statements.push(quote! {
                if let ::std::option::Option::Some(__sefir_email) =
                    ::sefir::__private::core::validate::EmailCheck::sefir_email(&self.#field_ident)
                {
                    if !::sefir::__private::core::validate::is_valid_email(__sefir_email) {
                        __sefir_errors.push(
                            #path_var.clone(),
                            "email",
                            "must be a valid email address",
                        );
                    }
                }
            });
        }

        if rules.has_length() {
            if !(common::is_string_like(ty) || common::is_vec_like(ty)) {
                return Err(syn::Error::new_spanned(
                    ty,
                    "`length` validation requires a String, Vec, or Option of one of those types",
                ));
            }
            if let Some(min) = rules.length_min.map(common::usize_token) {
                statements.push(quote! {
                    if let ::std::option::Option::Some(__sefir_len) =
                        ::sefir::__private::core::validate::LengthCheck::sefir_length(&self.#field_ident)
                    {
                        if __sefir_len < #min {
                            __sefir_errors.push(
                                #path_var.clone(),
                                "length",
                                ::std::format!("length must be at least {}", #min),
                            );
                        }
                    }
                });
            }
            if let Some(max) = rules.length_max.map(common::usize_token) {
                statements.push(quote! {
                    if let ::std::option::Option::Some(__sefir_len) =
                        ::sefir::__private::core::validate::LengthCheck::sefir_length(&self.#field_ident)
                    {
                        if __sefir_len > #max {
                            __sefir_errors.push(
                                #path_var.clone(),
                                "length",
                                ::std::format!("length must be at most {}", #max),
                            );
                        }
                    }
                });
            }
        }

        if rules.has_range() {
            if !common::is_numeric_like(ty) {
                return Err(syn::Error::new_spanned(
                    ty,
                    "`range` validation requires a numeric type or Option of one",
                ));
            }
            let min = rules.range_min.map(common::f64_token);
            let max = rules.range_max.map(common::f64_token);
            let body = match (&min, &max) {
                (Some(min), Some(max)) => quote! {
                    if __sefir_value < #min || __sefir_value > #max {
                        __sefir_errors.push(
                            #path_var.clone(),
                            "range",
                            ::std::format!("must be between {} and {}", #min, #max),
                        );
                    }
                },
                (Some(min), None) => quote! {
                    if __sefir_value < #min {
                        __sefir_errors.push(
                            #path_var.clone(),
                            "range",
                            ::std::format!("must be at least {}", #min),
                        );
                    }
                },
                (None, Some(max)) => quote! {
                    if __sefir_value > #max {
                        __sefir_errors.push(
                            #path_var.clone(),
                            "range",
                            ::std::format!("must be at most {}", #max),
                        );
                    }
                },
                (None, None) => quote! {},
            };
            statements.push(quote! {
                if let ::std::option::Option::Some(__sefir_value) =
                    ::sefir::__private::core::validate::RangeCheck::sefir_number(&self.#field_ident)
                {
                    #body
                }
            });
        }

        checks.push(quote! {
            {
                #(#statements)*
            }
        });
    }

    let silence = if checks.is_empty() {
        quote! { let _ = (__sefir_path, __sefir_errors); }
    } else {
        quote! {}
    };

    Ok(quote! {
        impl ::sefir::__private::core::Validate for #ident {
            fn validate(
                &self,
                __sefir_path: &str,
                __sefir_errors: &mut ::sefir::__private::core::ValidationErrors,
            ) {
                #silence
                #(#checks)*
            }
        }
    })
}
