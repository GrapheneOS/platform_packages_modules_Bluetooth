extern crate proc_macro;

use proc_macro::TokenStream;

use quote::quote;

use std::fs::File;
use std::io::Write;
use std::path::Path;

use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::token::Comma;
use syn::{Expr, FnArg, ItemTrait, Meta, Pat, TraitItem, parse_macro_input};

const OUTPUT_DEBUG: bool = false;

fn debug_output_to_file(r#gen: &proc_macro2::TokenStream, filename: String) {
    if !OUTPUT_DEBUG {
        return;
    }

    let filepath = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap())
        .join(filename)
        .to_str()
        .unwrap()
        .to_string();

    let path = Path::new(&filepath);
    let mut file = File::create(path).unwrap();
    file.write_all(r#gen.to_string().as_bytes()).unwrap();
}

/// Associates a function with a btif callback message.
#[proc_macro_attribute]
pub fn btif_callback(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let ori_item: proc_macro2::TokenStream = item.clone().into();
    let r#gen = quote! {
        #ori_item
    };
    r#gen.into()
}

/// Generates a dispatcher from a message to a function.
///
/// Example usage: This will generate a function called `dispatch_base_callbacks` to dispatch
/// `bt_topshim::btif::BaseCallbacks` to the functions in the defined trait.
///
/// ```ignore
/// #[btif_callbacks_dispatcher(dispatch_base_callbacks, BaseCallbacks)]
/// trait BtifBluetoothCallbacks {
///     #[btif_callback(Foo)]
///     fn foo(&mut self, param1: u32, param2: bool);
///     #[btif_callback(Bar)]
///     fn bar(&mut self);
/// }
/// ```
///
/// Structs can implement the callback trait like:
/// ```ignore
/// struct Struct1 {}
/// impl BtifBluetoothCallbacks for Struct1 {
///     fn foo(&mut self, param1: u32, param2: bool) {...}
///     fn bar(&mut self) {...}
/// }
///
/// struct Struct2 {}
/// impl BtifBluetoothCallbacks for Struct2 {
///     fn foo(&mut self, param1: u32, param2: bool) {...}
///     fn bar(&mut self) {...}
/// }
/// ```
///
/// The generated function can be called against any struct that implements the defined trait:
/// ```ignore
/// let struct1 = Struct1 {};
/// let struct2 = Struct2 {};
/// dispatch_base_callbacks(&mut struct1, BaseCallbacks::Foo(1, true));
/// dispatch_base_callbacks(&mut struct2, BaseCallbacks::Foo(2, false));
/// ```
#[proc_macro_attribute]
pub fn btif_callbacks_dispatcher(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = Punctuated::<Expr, Comma>::parse_separated_nonempty.parse(attr.clone()).unwrap();

    let fn_ident = if let Expr::Path(p) = &args[0] {
        p.path.get_ident().unwrap()
    } else {
        panic!("function name must be specified");
    };

    let callbacks_struct_ident = if let Expr::Path(p) = &args[1] {
        p.path.get_ident().unwrap()
    } else {
        panic!("callbacks struct ident must be specified");
    };

    let mut dispatch_arms = quote! {};

    let ast: ItemTrait = syn::parse(item.clone()).unwrap();
    let trait_ident = ast.ident;

    let mut fn_names = quote! {};
    for attr in ast.items {
        if let TraitItem::Method(m) = attr {
            let Some(attr) = m
                .attrs
                .iter()
                .find(|attr| attr.path.get_ident().unwrap().to_string().eq("btif_callback"))
            else {
                continue;
            };

            let attr_args = attr.parse_meta().unwrap();
            let btif_callback = if let Meta::List(meta_list) = attr_args {
                Some(meta_list.nested[0].clone())
            } else {
                None
            };

            if btif_callback.is_none() {
                continue;
            }

            let mut arg_names = quote! {};
            for input in m.sig.inputs {
                if let FnArg::Typed(t) = input {
                    if let Pat::Ident(i) = *t.pat {
                        let attr_name = i.ident;
                        arg_names = quote! { #arg_names #attr_name, };
                    }
                }
            }
            let method_ident = m.sig.ident;

            fn_names = quote! {
                #fn_names
                #method_ident,
            };

            dispatch_arms = quote! {
                #dispatch_arms
                #callbacks_struct_ident::#btif_callback(#arg_names) => {
                    obj.#method_ident(#arg_names);
                }
            };
        }
    }

    let ori_item = proc_macro2::TokenStream::from(item.clone());

    let r#gen = quote! {
        #ori_item
        pub(crate) fn #fn_ident<T: #trait_ident>(obj: &mut T, cb: #callbacks_struct_ident) {
            match cb {
                #dispatch_arms

                _ => println!("Unhandled callback arm {:?}", cb),
            }
        }
    };

    // TODO: Have a simple framework to turn on/off macro-generated code debug.
    debug_output_to_file(&r#gen, format!("out-{}.rs", fn_ident));

    r#gen.into()
}

#[proc_macro_attribute]
/// Implement a function to log the arguments of callbacks.
///
/// Example usage:
/// ```ignore
///     #[btif_callback(ExampleCallback)]
///     fn example_callback(&self, arg: i32);
///     ...
///     #[log_cb_args]
///     fn example_callback(&self, arg: i32) {
///         // The following is generated and added by the macro:
///         let log_string = format!("arg: {:?}", arg);
///         log::debug!(
///             "topshim in: {}: {}",
///             example_function,
///             log_string.as_str()
///         );
///
///         // The rest of the function stays as is:
///         ...
///     }
/// ```
pub fn log_cb_args(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let mut input = parse_macro_input!(item as syn::ItemFn);

    let fn_name = input.sig.ident.to_string();
    let mut args = quote! {};
    let mut args_format_vec: Vec<String> = vec![];
    for arg_values in &input.sig.inputs {
        if let FnArg::Typed(ref typed) = arg_values {
            if let Pat::Ident(pat_ident) = &*typed.pat {
                let ident = pat_ident.ident.clone();

                // Append arg value
                args = quote! {
                    #args format!("{:?}", &#ident),
                };

                // Expand format string for this arg
                args_format_vec.push("{:?}".to_string());
            }
        }
    }
    let args_format = args_format_vec.join(", ");

    let log_stmt = quote::quote! {
        {
            let log_string = format!(#args_format, #args);
            log::debug!("topshim in: {}: {}", #fn_name, log_string.as_str());
        }
    };
    input.block.stmts.insert(0, syn::parse(log_stmt.into()).unwrap());

    let output = quote::quote! {
        #input
    };
    output.into()
}
