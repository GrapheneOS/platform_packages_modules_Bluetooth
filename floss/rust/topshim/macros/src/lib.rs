//! Macro for topshim

extern crate proc_macro;

use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::parse::{Parse, ParseStream, Parser, Result};
use syn::token::Comma;
use syn::{Block, Expr, FnArg, Ident, Pat, Path, Stmt, Token, Type, parse_macro_input};

/// Parsed structure for callback variant
struct CbVariant {
    dispatcher: Type,
    fn_pair: (Ident, Path),
    arg_pairs: Vec<(Type, Option<Type>)>,
    stmts: Vec<Stmt>,
    logger: Option<Expr>,
}

impl Parse for CbVariant {
    fn parse(input: ParseStream) -> Result<Self> {
        // First thing should be the dispatcher
        let dispatcher: Type = input.parse()?;
        input.parse::<Token![,]>()?;

        // Name and return type are parsed
        let name: Ident = input.parse()?;
        input.parse::<Token![->]>()?;
        let rpath: Path = input.parse()?;

        let mut arg_pairs: Vec<(Type, Option<Type>)> = Vec::new();
        let mut stmts: Vec<Stmt> = Vec::new();
        let mut logger: Option<Expr> = None;

        while input.peek(Token![,]) {
            // Discard the comma
            input.parse::<Token![,]>()?;

            // Check if we're expecting the final Block and logger
            if input.peek(syn::token::Brace) {
                let block: Block = input.parse()?;
                stmts.extend(block.stmts);

                if input.peek(Token![,]) {
                    // Discard the comma
                    input.parse::<Token![,]>()?;
                    logger = Some(input.parse()?);
                }

                break;
            }

            // Grab the next type argument
            let start_type: Type = input.parse()?;

            if input.peek(Token![->]) {
                // Discard ->
                input.parse::<Token![->]>()?;

                // Try to parse Token![_]. If that works, we will
                // consume this value and not pass it forward.
                // Otherwise, try to parse as syn::Type and pass forward for
                // conversion.
                if input.peek(Token![_]) {
                    input.parse::<Token![_]>()?;
                    arg_pairs.push((start_type, None));
                } else {
                    let end_type: Type = input.parse()?;
                    arg_pairs.push((start_type, Some(end_type)));
                }
            } else {
                arg_pairs.push((start_type.clone(), Some(start_type)));
            }
        }

        // TODO: Validate there are no more tokens; currently they are ignored.
        Ok(CbVariant { dispatcher, fn_pair: (name, rpath), arg_pairs, stmts, logger })
    }
}

#[proc_macro]
/// Implement C function to convert callback into enum variant.
///
/// Expected syntax:
///     ```compile_fail
///     cb_variant(DispatcherType, function_name -> EnumType::Variant, args..., {
///         // Statements (maybe converting types)
///         // Args in order will be _0, _1, etc.
///     })
///     ```
///
/// args can do conversions inline as well. In order for conversions to work, the relevant
/// From<T> trait should also be implemented.
///
/// Example:
///     u32 -> BtStatus (requires impl From<u32> for BtStatus)
///
/// To consume a value during conversion, you can use "Type -> _". This is useful when you want
/// to convert a pointer + size into a single Vec (i.e. using ptr_to_vec).
///
/// Example:
///     u32 -> _
pub fn cb_variant(input: TokenStream) -> TokenStream {
    let parsed_cptr = parse_macro_input!(input as CbVariant);

    let dispatcher = parsed_cptr.dispatcher;
    let (ident, cb_enum) = parsed_cptr.fn_pair;

    let mut stmts = quote! {};
    for stmt in parsed_cptr.stmts {
        stmts.extend(quote! { #stmt });
    }

    let mut params = quote! {};
    let mut args = quote! {};
    let mut args_debug_format = vec![];
    let mut args_debug = quote! {};
    for (i, (from_type, to_type)) in parsed_cptr.arg_pairs.iter().enumerate() {
        let ident = format_ident!("_{}", i);
        params.extend(quote! { #ident: #from_type, });

        if let Some(to_type) = to_type {
            // Argument needs an into translation if it doesn't match the from_type
            if from_type != to_type {
                stmts.extend(quote! { let #ident = #to_type::from(#ident); });
            }
            args_debug_format.push("|{}|");
            args_debug.extend(quote! { bt_logger::LoggerFormatter::log(&#ident), });
            args.extend(quote! { #ident, });
        }
    }
    let args_debug_format = args_debug_format.join(", ");

    let logger = parsed_cptr.logger.unwrap_or(
        syn::parse2(quote! {
            bt_logger::Logger::Enable(
                bt_logger::LoggerOptions::LogAll,
                bt_logger::LoggerVerbosity::Verbose,
            )
        })
        .unwrap(),
    );

    let cb_enum_str =
        cb_enum.segments.iter().map(|x| x.ident.to_string()).collect::<Vec<_>>().join("::");
    let dispatcher_str = quote!(#dispatcher).to_string();
    let tokens = quote! {
        #[allow(clippy::too_many_arguments)]
        fn #ident(#params) {
            #stmts
            let args_formatted = format!(#args_debug_format, #args_debug);
            bt_logger::Logger::log(
                #logger, "topshim in", #dispatcher_str, #cb_enum_str, args_formatted.as_str()
            );
            (get_dispatchers()
                .lock()
                .expect("Couldn't lock dispatchers!")
                .get::<#dispatcher>()
                .expect(concat!("Couldn't find dispatcher type: ", #dispatcher_str))
                .clone()
                .lock()
                .expect(concat!("Couldn't lock specific dispatcher: ", #dispatcher_str))
                .dispatch)(#cb_enum(#args));
        }
    };

    TokenStream::from(tokens)
}

// TODO: Replace below macro with a public crate, such as https://crates.io/crates/adorn
#[proc_macro_attribute]
/// Macro to check if the profile has been initialized
///
/// Function who applies this macro should also include log::warn and the self must implement
/// fn is_initialized(&self) -> bool
///
/// Example:
///     ```
///     use log::warn;
///     #[profile_enabled_or]
///     fn foo(&self) {
///         // actual code
///     }
///     ```
///     expands as
///     ```
///     use log::warn;
///     fn foo(&self) {
///         if !self.is_enabled() {
///             warn!("Tried to {} but internal hasn't been enabled", "foo");
///             return ;
///         }
///         // actual code
///     }
///     ```
/// One can specify a return value on uninitialized case
///     ```
///     use log::warn;
///     #[profile_enabled_or("not ready")]
///     fn foo(&self) -> &str {
///         // actual code
///     }
///     ```
///     expands as
///     ```
///     use log::warn;
///     fn foo(&self) -> &str {
///         if !self.is_enabled() {
///             warn!("Tried to {} but internal hasn't been enabled", "foo");
///             return "not ready";
///         }
///         // actual code
///         return "success"
///     }
///     ```
pub fn profile_enabled_or(attr: TokenStream, item: TokenStream) -> TokenStream {
    generate_profile_enabled_or_tokenstream(item, attr.to_string())
}

/// Similar to profile_enabled_or but return Default::default() when profile is not enabled.
#[proc_macro_attribute]
pub fn profile_enabled_or_default(_attr: TokenStream, item: TokenStream) -> TokenStream {
    generate_profile_enabled_or_tokenstream(item, String::from("Default::default()"))
}

fn generate_profile_enabled_or_tokenstream(item: TokenStream, attr_string: String) -> TokenStream {
    let mut input = syn::parse_macro_input!(item as syn::ItemFn);

    let fn_name = input.sig.ident.to_string();

    let ret_stmt: proc_macro2::TokenStream = format!("return {attr_string};").parse().unwrap();

    let check_block = quote::quote! {
        if !self.is_enabled() {
            warn!("Tried to {} but internal hasn't been enabled", #fn_name);
            #ret_stmt
        }
    };

    input.block.stmts.insert(0, syn::parse(check_block.into()).unwrap());

    let output = quote::quote! {
        #input
    };

    output.into()
}

/// Generate impl cxx::ExternType for the trivial types in bindings.
///
/// This is only needed if they need to be share with the cxx-bridge blocks.
///
/// Usage (assume the C++ type some::ns::sample_t is defined in types/some_samples.h):
/// ```ignore
/// #[gen_cxx_extern_trivial]
/// type SampleType = bindings::some::ns::sample_t;
/// ```
///
/// Which generates the type info below for cxx-bridge:
/// ```ignore
/// unsafe impl cxx::ExternType for SampleType {
///     type Id = cxx::type_id!("some::ns::sample_t");
///     type Kind = cxx::kind::Trivial;
/// }
/// ```
///
/// To use the binding type in a cxx::bridge block, include the header and (optionally) assign
/// the namespace and name for the C++ type.
/// ```ignore
/// #[cxx::bridge]
/// mod ffi {
///     unsafe extern "C++" {
///         include!("types/some_samples.h");
///
///         #[namespace = "some::ns"]
///         #[cxx_name = "sample_t"]
///         type SampleType = super::SampleType;
///     }
/// }
/// ```
#[proc_macro_attribute]
pub fn gen_cxx_extern_trivial(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let input = syn::parse_macro_input!(item as syn::ItemType);

    let ident = input.ident.clone();

    let segs = match *input.ty {
        Type::Path(syn::TypePath {
            qself: None,
            path: Path { leading_colon: None, ref segments },
        }) => segments,
        _ => panic!("Unsupported type"),
    };

    let mut iter = segs.into_iter();

    match iter.next() {
        Some(seg) if seg.ident == "bindings" => {}
        _ => panic!("Unexpected type: Must starts with \"bindings::\""),
    }

    match iter.clone().next() {
        Some(seg) if seg.ident == "root" => {
            // Skip the "root" module in bindings
            iter.next();
        }
        _ => {}
    }

    let cxx_ident = iter.map(|seg| seg.ident.to_string()).collect::<Vec<String>>().join("::");

    if cxx_ident.is_empty() {
        panic!("Empty cxx ident");
    }

    quote! {
        #input

        unsafe impl cxx::ExternType for #ident {
            type Id = cxx::type_id!(#cxx_ident);
            type Kind = cxx::kind::Trivial;
        }
    }
    .into()
}

/// Generate impl cxx::ExternType for a trivial newtype struct.
///
/// This is an alternative to `gen_cxx_extern_trivial` for use with newtype
/// structs instead of type aliases, which is useful for satisfying the
/// orphan rule with primitive types.
///
/// This macro prepends a #[repr(transparent)] to the struct to make sure
/// the memory layout is the same.
///
/// Usage (assume C++ type `some::ns::sample_t` is `u8`):
/// ```ignore
/// #[gen_cxx_extern_trivial_tuple]
/// pub struct SampleType(bindings::some::ns::sample_t);
/// ```
#[proc_macro_attribute]
pub fn gen_cxx_extern_trivial_tuple(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let input = syn::parse_macro_input!(item as syn::ItemStruct);

    let ident = input.ident.clone();

    let inner_type = if let syn::Fields::Unnamed(fields) = &input.fields {
        if fields.unnamed.len() != 1 {
            panic!("Struct must have exactly one field");
        }
        &fields.unnamed.first().unwrap().ty
    } else {
        panic!("gen_cxx_extern_trivial_tuple only supports tuple structs");
    };

    let segs = match inner_type {
        Type::Path(syn::TypePath { qself: None, path: Path { leading_colon: None, segments } }) => {
            segments
        }
        _ => panic!("Unsupported type in struct field"),
    };

    let mut iter = segs.iter();

    match iter.next() {
        Some(seg) if seg.ident == "bindings" => {}
        _ => panic!("Unexpected type: Must starts with \"bindings::\""),
    }

    if let Some(seg) = iter.clone().next()
        && seg.ident == "root"
    {
        // Skip the "root" module in bindings
        iter.next();
    }

    let cxx_ident = iter.map(|seg| seg.ident.to_string()).collect::<Vec<String>>().join("::");

    if cxx_ident.is_empty() {
        panic!("Empty cxx ident");
    }

    quote! {
        #[repr(transparent)]
        #input

        unsafe impl cxx::ExternType for #ident {
            type Id = cxx::type_id!(#cxx_ident);
            type Kind = cxx::kind::Trivial;
        }
    }
    .into()
}

#[proc_macro_attribute]
/// Implement a function to log the arguments of another function.
///
/// Example usage:
/// ```ignore
///     #[log_topshim_out("Iface")]
///     pub fn example_function(&self, arg: i32) {
///         // The following is generated and added by the macro:
///         let log_string = format!("arg: {:?}", arg);
///         log::debug!(
///             "topshim out: {}: {}",
///             example_function,
///             log_string.as_str()
///         );
///
///         // The rest of the function stays as is:
///         ...
///     }
///
///     #[log_topshim_out("Iface", Logger::Enable(LoggerOptions::LogAll, LoggerVerbosity::Info))]
///     pub fn example_function2(&self) {
///         ...
///     }
/// ```
///
/// # Args
///
/// `interface`: Name of the interface where this method belongs to (only for logging).
/// `dbus_logging`: enum bt_logger::Logger, optional. Whether to enable logging and the log
///                 verbosity. Note that log is disabled by default for outgoing dbus messages, but
///                 enabled by default with verbose level for incoming messages.
pub fn log_topshim_out(attr: TokenStream, item: TokenStream) -> TokenStream {
    let mut input = parse_macro_input!(item as syn::ItemFn);

    let fn_name = input.sig.ident.to_string();
    let mut args = quote! {};
    let mut args_format: Vec<&str> = vec![];
    for arg_values in &input.sig.inputs {
        if let FnArg::Typed(typed) = arg_values
            && let Pat::Ident(pat_ident) = &*typed.pat
        {
            let ident = pat_ident.ident.clone();
            let type_ = if let Type::Reference(ty) = &*typed.ty {
                // Remove reference (&) if it's not a reference of slice so we only need to
                // implement LoggerFormatter for the owned one. Somehow we can't do the same for
                // slices, so just keep it.
                if let Type::Slice(_) = &*ty.elem { typed.ty.clone() } else { ty.elem.clone() }
            } else {
                typed.ty.clone()
            };
            args.extend(quote! { <#type_ as bt_logger::LoggerFormatter>::log(&#ident), });
            args_format.push("|{}|");
        }
    }
    let args_format = args_format.join(", ");

    let attrs =
        syn::punctuated::Punctuated::<Expr, Comma>::parse_separated_nonempty.parse(attr).unwrap();
    let Expr::Lit(intf_name) = &attrs[0] else { panic!("Interface name must be specified") };

    let logger = if attrs.len() == 1 {
        quote! {
            bt_logger::Logger::Enable(
                bt_logger::LoggerOptions::LogAll,
                bt_logger::LoggerVerbosity::Verbose,
            )
        }
    } else {
        let logger = &attrs[1];
        quote! { #logger }
    };

    let log_stmt = quote::quote! {
        {
            let log_string = format!(#args_format, #args);
            bt_logger::Logger::log(#logger, "topshim out", #intf_name, #fn_name, log_string.as_str());
        }
    };
    input.block.stmts.insert(0, syn::parse(log_stmt.into()).unwrap());
    quote! { #input }.into()
}
