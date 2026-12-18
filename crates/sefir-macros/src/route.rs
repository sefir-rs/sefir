use proc_macro2::{Literal, TokenStream};
use quote::{ToTokens, quote};
use syn::parse::{Parse, ParseStream};
use syn::{
    Expr, ExprLit, FnArg, GenericArgument, ItemFn, Lit, LitStr, Meta, PathArguments, ReturnType,
    Token, Type,
};

#[derive(Debug, Clone, Copy)]
pub(crate) enum RouteMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
}

impl RouteMethod {
    fn variant(self) -> TokenStream {
        match self {
            Self::Get => quote!(Get),
            Self::Post => quote!(Post),
            Self::Put => quote!(Put),
            Self::Patch => quote!(Patch),
            Self::Delete => quote!(Delete),
            Self::Head => quote!(Head),
            Self::Options => quote!(Options),
        }
    }
}

struct RouteArgs {
    path: LitStr,
    options: Vec<Meta>,
}

impl Parse for RouteArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let path: LitStr = input.parse()?;
        let mut options = Vec::new();
        while input.peek(Token![,]) {
            input.parse::<Token![,]>()?;
            if input.is_empty() {
                break;
            }
            options.push(input.parse::<Meta>()?);
        }
        Ok(Self { path, options })
    }
}

#[derive(Default)]
struct Options {
    status: Option<u16>,
    body_limit: Option<usize>,
    tags: Vec<String>,
    summary: Option<String>,
    description: Option<String>,
    operation_id: Option<String>,
    hidden: bool,
    security: Vec<String>,
    response: Option<Type>,
    body: Option<Type>,
}

fn parse_string(expr: &Expr, option: &str) -> syn::Result<String> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(value),
            ..
        }) => Ok(value.value()),
        other => Err(syn::Error::new_spanned(
            other,
            format!("`{option}` expects a string literal"),
        )),
    }
}

fn parse_options(metas: Vec<Meta>) -> syn::Result<Options> {
    let mut options = Options::default();
    for meta in metas {
        match &meta {
            Meta::Path(path) if path.is_ident("hidden") => {
                options.hidden = true;
            }
            Meta::NameValue(name_value) => {
                let name = name_value
                    .path
                    .get_ident()
                    .map(ToString::to_string)
                    .unwrap_or_default();
                match name.as_str() {
                    "status" => {
                        let Expr::Lit(ExprLit {
                            lit: Lit::Int(value),
                            ..
                        }) = &name_value.value
                        else {
                            return Err(syn::Error::new_spanned(
                                &name_value.value,
                                "`status` expects an integer literal such as 201",
                            ));
                        };
                        let status: u16 = value.base10_parse()?;
                        if !(100..=599).contains(&status) {
                            return Err(syn::Error::new_spanned(
                                value,
                                "`status` must be a valid HTTP status code between 100 and 599",
                            ));
                        }
                        options.status = Some(status);
                    }
                    "body_limit" => {
                        let Expr::Lit(ExprLit {
                            lit: Lit::Int(value),
                            ..
                        }) = &name_value.value
                        else {
                            return Err(syn::Error::new_spanned(
                                &name_value.value,
                                "`body_limit` expects a positive integer literal of bytes, such as 65536",
                            ));
                        };
                        let limit: usize = value.base10_parse()?;
                        if limit == 0 {
                            return Err(syn::Error::new_spanned(
                                value,
                                "`body_limit` must be at least 1 byte",
                            ));
                        }
                        options.body_limit = Some(limit);
                    }
                    "tag" => options.tags.push(parse_string(&name_value.value, "tag")?),
                    "summary" => {
                        options.summary = Some(parse_string(&name_value.value, "summary")?);
                    }
                    "description" => {
                        options.description = Some(parse_string(&name_value.value, "description")?);
                    }
                    "operation_id" => {
                        options.operation_id =
                            Some(parse_string(&name_value.value, "operation_id")?);
                    }
                    "security" => {
                        options
                            .security
                            .push(parse_string(&name_value.value, "security")?);
                    }
                    "response" => {
                        options.response =
                            Some(syn::parse2::<Type>(name_value.value.to_token_stream())?);
                    }
                    "body" => {
                        options.body =
                            Some(syn::parse2::<Type>(name_value.value.to_token_stream())?);
                    }
                    other => {
                        return Err(syn::Error::new_spanned(
                            &name_value.path,
                            format!(
                                "unsupported route option `{other}`; expected status, body_limit, tag, summary, description, operation_id, security, response, body, or hidden"
                            ),
                        ));
                    }
                }
            }
            other => {
                return Err(syn::Error::new_spanned(
                    other,
                    "unsupported route option; expected `hidden` or `name = value`",
                ));
            }
        }
    }
    Ok(options)
}

fn last_segment(ty: &Type) -> Option<(&syn::PathSegment, &Type)> {
    match ty {
        Type::Group(group) => last_segment(&group.elem),
        Type::Paren(paren) => last_segment(&paren.elem),
        Type::Path(type_path) if type_path.qself.is_none() => {
            let segment = type_path.path.segments.last()?;
            Some((segment, ty))
        }
        _ => None,
    }
}

fn first_type_argument(arguments: &PathArguments) -> Option<&Type> {
    match arguments {
        PathArguments::AngleBracketed(args) => args.args.iter().find_map(|arg| {
            if let GenericArgument::Type(ty) = arg {
                Some(ty)
            } else {
                None
            }
        }),
        _ => None,
    }
}

fn find_json_payload(ty: &Type) -> Option<&Type> {
    match ty {
        Type::Group(group) => find_json_payload(&group.elem),
        Type::Paren(paren) => find_json_payload(&paren.elem),
        Type::Tuple(tuple) => tuple.elems.iter().find_map(find_json_payload),
        Type::Path(type_path) if type_path.qself.is_none() => {
            let segment = type_path.path.segments.last()?;
            let name = segment.ident.to_string();
            match name.as_str() {
                "Json" => first_type_argument(&segment.arguments),
                "ApiResult" | "Result" | "Created" | "WithStatus" | "Validated" => {
                    first_type_argument(&segment.arguments).and_then(find_json_payload)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

#[derive(Default)]
struct ExtractorDocs {
    path_params: Option<Type>,
    query_params: Option<Type>,
    request_body: Option<Type>,
    multipart: bool,
}

fn collect_extractors(item: &ItemFn) -> ExtractorDocs {
    let mut docs = ExtractorDocs::default();
    for input in &item.sig.inputs {
        let FnArg::Typed(pat_type) = input else {
            continue;
        };
        collect_extractor_type(&pat_type.ty, &mut docs);
    }
    docs
}

fn collect_extractor_type(ty: &Type, docs: &mut ExtractorDocs) {
    let Some((segment, _)) = last_segment(ty) else {
        return;
    };
    let name = segment.ident.to_string();
    match name.as_str() {
        "Json" => {
            if docs.request_body.is_none() {
                docs.request_body = first_type_argument(&segment.arguments).cloned();
            }
        }
        "Multipart" | "SpooledMultipart" => {
            docs.multipart = true;
        }
        "Path" => {
            if docs.path_params.is_none() {
                docs.path_params = first_type_argument(&segment.arguments).cloned();
            }
        }
        "Query" => {
            if docs.query_params.is_none() {
                docs.query_params = first_type_argument(&segment.arguments).cloned();
            }
        }
        "Validated" => {
            if let Some(inner) = first_type_argument(&segment.arguments)
                && let Some((inner_segment, _)) = last_segment(inner)
            {
                let inner_name = inner_segment.ident.to_string();
                if inner_name == "Json" || inner_name == "Query" {
                    collect_extractor_type(inner, docs);
                }
            }
        }
        _ => {}
    }
}

fn expand(method: RouteMethod, attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let args: RouteArgs = syn::parse2(attr)?;
    let path_value = args.path.value();
    if !path_value.starts_with('/') {
        return Err(syn::Error::new_spanned(
            &args.path,
            "route paths must start with `/`, for example `\"/users/{id}\"`",
        ));
    }
    if path_value
        .split('/')
        .any(|segment| segment.starts_with(':'))
    {
        return Err(syn::Error::new_spanned(
            &args.path,
            "use OpenAPI-style path parameters such as `{id}`, not `:id`",
        ));
    }
    let options = parse_options(args.options)?;
    let item_fn: ItemFn = syn::parse2(item)?;

    if item_fn.sig.asyncness.is_none() {
        return Err(syn::Error::new_spanned(
            item_fn.sig.fn_token,
            "Sefir route handlers must be `async fn`",
        ));
    }
    if !item_fn.sig.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &item_fn.sig.generics,
            "Sefir route handlers cannot declare generic parameters yet",
        ));
    }

    let fn_ident = &item_fn.sig.ident;
    let docs = collect_extractors(&item_fn);
    let status = options.status.unwrap_or(200);
    let status_literal = Literal::u16_unsuffixed(status);
    let method_variant = method.variant();
    let path_literal = &args.path;

    let body_type: Option<&Type> = options.body.as_ref().or(docs.request_body.as_ref());
    let response_type: Option<&Type> =
        options
            .response
            .as_ref()
            .or_else(|| match &item_fn.sig.output {
                ReturnType::Type(_, ty) => find_json_payload(ty),
                ReturnType::Default => None,
            });

    let operation_id = options
        .operation_id
        .clone()
        .unwrap_or_else(|| fn_ident.to_string());

    let mut steps = Vec::new();
    steps.push(quote! {
        let mut __sefir_spec = ::sefir::__private::core::RouteSpec::new(
            ::sefir::__private::core::Method::#method_variant,
            #path_literal,
            #status_literal,
        );
    });
    steps.push(quote! {
        __sefir_spec = __sefir_spec.operation_id(#operation_id);
    });
    if let Some(limit) = options.body_limit {
        let limit_literal = Literal::usize_unsuffixed(limit);
        steps.push(quote! {
            __sefir_spec = __sefir_spec.body_limit(#limit_literal);
        });
    }
    for tag in &options.tags {
        steps.push(quote! { __sefir_spec = __sefir_spec.tag(#tag); });
    }
    if let Some(summary) = &options.summary {
        steps.push(quote! { __sefir_spec = __sefir_spec.summary(#summary); });
    }
    if let Some(description) = &options.description {
        steps.push(quote! { __sefir_spec = __sefir_spec.description(#description); });
    }
    if options.hidden {
        steps.push(quote! { __sefir_spec = __sefir_spec.hidden(true); });
    }
    for scheme in &options.security {
        steps.push(quote! { __sefir_spec = __sefir_spec.security(#scheme); });
    }
    // Schema generation is skipped when the facade is built without the
    // `openapi` feature. In that mode DTOs do not need to implement `Schema`
    // and no OpenAPI metadata is collected.
    if cfg!(feature = "openapi") {
        if let Some(path_ty) = &docs.path_params {
            steps.push(quote! {
                __sefir_spec = __sefir_spec.add_path_params(
                    <#path_ty as ::sefir::__private::core::Schema>::schema(),
                );
            });
        }
        if let Some(query_ty) = &docs.query_params {
            steps.push(quote! {
                __sefir_spec = __sefir_spec.add_query_params(
                    <#query_ty as ::sefir::__private::core::Schema>::schema(),
                );
            });
        }
        if docs.multipart {
            steps.push(quote! {
                __sefir_spec = __sefir_spec.with_multipart_body();
            });
        } else if let Some(body_ty) = body_type {
            steps.push(quote! {
                __sefir_spec = __sefir_spec.with_json_body(
                    <#body_ty as ::sefir::__private::core::Schema>::schema(),
                );
            });
        }
        if let Some(response_ty) = response_type {
            steps.push(quote! {
                __sefir_spec = __sefir_spec.with_json_response(
                    #status_literal,
                    <#response_ty as ::sefir::__private::core::Schema>::schema(),
                );
            });
        } else {
            steps.push(quote! {
                __sefir_spec = __sefir_spec.with_empty_response(#status_literal);
            });
        }
    }

    let module_doc = quote! {
        #[doc(hidden)]
        #[allow(
            non_snake_case,
            missing_docs,
            unreachable_pub,
            unused_imports,
            clippy::all
        )]
        pub mod #fn_ident {
            use super::*;

            pub fn __sefir_route() -> ::sefir::__private::core::RouteEntry {
                #(#steps)*
                ::sefir::__private::core::RouteEntry::new(__sefir_spec, super::#fn_ident)
            }
        }
    };

    Ok(quote! {
        #item_fn
        #module_doc
    })
}

pub(crate) fn expand_route(
    method: RouteMethod,
    attr: TokenStream,
    item: TokenStream,
) -> TokenStream {
    match expand(method, attr, item) {
        Ok(tokens) => tokens,
        Err(error) => error.to_compile_error(),
    }
}
