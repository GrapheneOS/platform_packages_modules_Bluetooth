//! Attribute macros for Bluetooth Logger

extern crate proc_macro;

use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::{Data, DeriveInput, Fields, FieldsNamed, FieldsUnnamed, Ident, parse_macro_input};

/// Derive attribute that implements LoggerFormatter with std::fmt::Debug.
#[proc_macro_derive(LogUseDebug)]
pub fn logger_formatter_log_use_debug_derive(input: TokenStream) -> TokenStream {
    let name = parse_macro_input!(input as DeriveInput).ident;
    TokenStream::from(quote! { impl bt_logger::LoggerFormatterUseDebug for #name {} })
}

/// Derive attribute that implements LoggerFormatter by applying LoggerFormatter::log recursively
/// into each field.
#[proc_macro_derive(LogRecursive)]
pub fn logger_formatter_recursive_derive(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let name = &input.ident;
    let body = match input.data {
        Data::Struct(st) => match &st.fields {
            Fields::Named(fields) => {
                let formatter = build_named_fields_formatter(name, fields);
                // struct can be matched with a single arm
                quote! { match data { #formatter } }
            }
            Fields::Unnamed(fields) => {
                let formatter = build_unnamed_fields_formatter(name, fields);
                // struct can be matched with a single arm
                quote! { match data { #formatter } }
            }
            Fields::Unit => {
                let name_str = name.to_string();
                quote! { String::from(#name_str), }
            }
        },
        Data::Enum(en) => {
            let mut arms = quote! {};
            for variant in en.variants {
                let variant_name = &variant.ident;
                let arm = match &variant.fields {
                    Fields::Named(fields) => {
                        let arm = build_named_fields_formatter(variant_name, fields);
                        quote! { #name :: #arm }
                    }
                    Fields::Unnamed(fields) => {
                        let arm = build_unnamed_fields_formatter(variant_name, fields);
                        quote! { #name :: #arm }
                    }
                    Fields::Unit => {
                        let variant_name_str = variant_name.to_string();
                        quote! { #name :: #variant_name => String::from(#variant_name_str), }
                    }
                };
                arms.extend(quote! { #arm });
            }
            quote! { match data { #arms } }
        }
        Data::Union(_) => unimplemented!(),
    };
    TokenStream::from(quote! {
        impl bt_logger::LoggerFormatter for #name { fn log(data: &Self) -> String { #body } }
    })
}

/// Build the formatter as a `match` arm so this can be reused by both struct and enum:
///     Name { field1, field2, ... } => format!("Name({}, {}, ...)", field1, field2, ...),
fn build_named_fields_formatter(name: &Ident, fields: &FieldsNamed) -> proc_macro2::TokenStream {
    let mut match_args = quote! {};
    let mut log_format = vec![];
    let mut log_args = quote! {};
    for field in &fields.named {
        let Some(field_ident) = &field.ident else { continue };
        let field_type = &field.ty;

        match_args.extend(quote! { #field_ident, });
        log_format.push(format!("{}: {{}}", field_ident)); // "field_ident: {}"
        log_args.extend(quote! { <#field_type as bt_logger::LoggerFormatter>::log(#field_ident), });
    }
    let mut log_format = log_format.join(", ");
    // Given an example: struct BluetoothDevice { address: RawAddress, name: String }
    // At this point the |log_format| would be: "address: {}, name: {}"
    // Now, wrap it with curly braces and prepend the structure name so it becomes:
    //     "BluetoothDevice { address: {}, name: {} }"
    log_format.insert_str(0, " {{ ");
    log_format.push_str(" }}");
    log_format.insert_str(0, name.to_string().as_str());
    quote! { #name { #match_args } => format!(#log_format, #log_args), }
}

/// Build the formatter as a `match` arm so this can be reused by both tuple struct and enum:
///     Name(_1, _2, ...) => format!("Name({}, {}, ...)", _1, _2, ...),
fn build_unnamed_fields_formatter(
    name: &Ident,
    fields: &FieldsUnnamed,
) -> proc_macro2::TokenStream {
    let mut match_names = quote! {};
    let mut log_args = quote! {};
    for (i, field) in fields.unnamed.iter().enumerate() {
        let field_type = &field.ty;
        let match_name = format_ident!("_{}", i);

        match_names.extend(quote! { #match_name, });
        log_args.extend(quote! { <#field_type as bt_logger::LoggerFormatter>::log(#match_name), });
    }
    // Given an example: struct BluetoothDevice(RawAddress, String)
    // The |log_format| should be "BluetoothDevice({}, {})" where the number of the curly braces
    // pairs equals the flelds length.
    let log_format = format!("{}({})", name, vec!["{}"; fields.unnamed.len()].join(", "));
    quote! { #name(#match_names) => format!(#log_format, #log_args), }
}
