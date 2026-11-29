//! `#[hotpath::gate(deny = Alloc | Locks | Threads)]` attribute macro.

use proc_macro::TokenStream;

#[proc_macro_attribute]
pub fn gate(_attr: TokenStream, item: TokenStream) -> TokenStream {
    // Scaffold: parse `deny = ...` and forward the item unchanged.
    // Full parsing/rewriting is tracked in issue #4.
    item
}
