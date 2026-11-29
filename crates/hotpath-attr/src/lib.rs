//! `#[hotpath::gate(deny = Alloc | Threads | Faults | Locks)]`
//!
//! Zero runtime dependencies: the attribute is parsed from raw token
//! streams. The annotated function's body is moved into an inner function
//! and a thin wrapper arms the gate, calls it, and checks the gate before
//! returning — so `return` and `?` keep their original semantics and
//! enforcement still runs on early returns.
//!
//! Supported today: free functions and methods with identifier-style
//! argument patterns (`x`, `mut x`, `&self`, ...), no generics, no async,
//! no where-clauses. Anything else is rejected with a clear compile error
//! rather than silently miscompiled.

use proc_macro::{Delimiter, Group, Span, TokenStream, TokenTree};

#[proc_macro_attribute]
pub fn gate(attr: TokenStream, item: TokenStream) -> TokenStream {
    let deny = match parse_deny_attr(attr) {
        Ok(deny) => deny,
        Err(msg) => return compile_error(&msg, Span::call_site()),
    };
    match expand(&deny, item) {
        Ok(ts) => ts,
        Err((msg, span)) => compile_error(&msg, span),
    }
}

fn compile_error(msg: &str, span: Span) -> TokenStream {
    let err: TokenStream = format!("::core::compile_error!({:?});", msg)
        .parse()
        .expect("generated compile_error is valid");
    let mut ts = TokenStream::new();
    let _ = span;
    ts.extend(err);
    ts
}

const INVARIANTS: [&str; 5] = ["Alloc", "Threads", "Faults", "Locks", "Syscalls"];

fn parse_deny_attr(attr: TokenStream) -> Result<Vec<String>, String> {
    let toks: Vec<TokenTree> = attr.into_iter().collect();
    let need = |i: usize| -> Result<(), String> {
        if i >= toks.len() {
            Err("hotpath::gate expects `deny = Invariant | Invariant` \
                 (known: Alloc, Threads, Faults, Locks)"
                .to_string())
        } else {
            Ok(())
        }
    };
    let usage = "hotpath::gate expects `deny = Invariant | Invariant`".to_string();

    let mut i = 0;
    need(i)?;
    match &toks[i] {
        TokenTree::Ident(id) if id.to_string() == "deny" => i += 1,
        _ => return Err(usage),
    }
    need(i)?;
    match &toks[i] {
        TokenTree::Punct(p) if p.as_char() == '=' => i += 1,
        _ => return Err(format!("{usage}: expected `=` after `deny`")),
    }

    let mut deny = Vec::new();
    loop {
        need(i)?;
        match &toks[i] {
            TokenTree::Ident(id) => {
                let name = id.to_string();
                if !INVARIANTS.contains(&name.as_str()) {
                    return Err(format!(
                        "hotpath::gate: unknown invariant `{name}` \
                         (known: Alloc, Threads, Faults, Locks)"
                    ));
                }
                deny.push(name);
                i += 1;
            }
            _ => {
                return Err(format!(
                    "{usage}: expected an invariant name (Alloc, Threads, Faults, Locks)"
                ))
            }
        }
        if i == toks.len() {
            break;
        }
        match &toks[i] {
            TokenTree::Punct(p) if p.as_char() == '|' => i += 1,
            _ => {
                return Err(format!(
                    "{usage}: separate invariants with `|`, e.g. `deny = Alloc | Threads`"
                ))
            }
        }
    }
    if deny.is_empty() {
        return Err(usage);
    }
    Ok(deny)
}

struct FnParts {
    prefix: String,
    name: String,
    args: Group,
    ret: TokenStream,
    body: Group,
    name_span: Span,
}

fn expand(deny: &[String], item: TokenStream) -> Result<TokenStream, (String, Span)> {
    let p = split_fn(item)?;
    let mut deny_list = String::new();
    for (i, d) in deny.iter().enumerate() {
        if i > 0 {
            deny_list.push_str(", ");
        }
        deny_list.push_str(&format!("::hotpath::Deny::{d}"));
    }
    let ret = p.ret.to_string();
    let ret_ann = if ret.trim().is_empty() {
        String::new()
    } else {
        format!(" {ret} ")
    };
    let source = format!(
        "{prefix} fn {name} {args} {ret} {{\
             let __hotpath_gate = ::hotpath::Gate::arm_at({site:?}, &[{deny_list}]);\
             let __hotpath_result = (move || {ret_ann}{body})();\
             __hotpath_gate.check();\
             __hotpath_result\
         }}",
        name = p.name,
        prefix = p.prefix,
        args = p.args,
        site = p.name,
        deny_list = deny_list,
        ret_ann = ret_ann,
        ret = ret,
        body = p.body,
    );
    source.parse::<TokenStream>().map_err(|e| {
        (
            format!("hotpath::gate: internal expansion error: {e}"),
            p.name_span,
        )
    })
}

fn split_fn(item: TokenStream) -> Result<FnParts, (String, Span)> {
    let toks: Vec<TokenTree> = item.into_iter().collect();
    let mut i = 0;
    let mut prefix_str = String::new();
    while i < toks.len() {
        match &toks[i] {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                prefix_str.push_str(&toks[i].to_string());
                i += 1;
                if let Some(TokenTree::Punct(p)) = toks.get(i) {
                    if p.as_char() == '!' {
                        prefix_str.push('!');
                        i += 1;
                    }
                }
                match toks.get(i) {
                    Some(TokenTree::Group(_)) => {
                        prefix_str.push_str(&toks[i].to_string());
                        i += 1;
                    }
                    _ => {
                        return Err((
                            "hotpath::gate: malformed attribute before function".to_string(),
                            Span::call_site(),
                        ))
                    }
                }
            }
            TokenTree::Ident(id) => {
                let s = id.to_string();
                if s == "fn" {
                    break;
                }
                match s.as_str() {
                    "pub" | "crate" => {
                        prefix_str.push_str(&s);
                        i += 1;
                        if let Some(TokenTree::Group(g)) = toks.get(i) {
                            if g.delimiter() == Delimiter::Parenthesis {
                                prefix_str.push_str(&toks[i].to_string());
                                i += 1;
                            }
                        }
                    }
                    "async" => {
                        return Err((
                            "hotpath::gate: async functions are not supported yet \
                             (the gate must be checked on the calling thread)"
                                .to_string(),
                            id.span(),
                        ))
                    }
                    "const" | "unsafe" | "extern" => {
                        return Err((
                            format!("hotpath::gate: `{s}` functions are not supported yet"),
                            id.span(),
                        ))
                    }
                    _ => {
                        return Err((
                            "hotpath::gate: expected a function declaration".to_string(),
                            id.span(),
                        ))
                    }
                }
            }
            _ => {
                return Err((
                    "hotpath::gate: expected a function declaration".to_string(),
                    Span::call_site(),
                ))
            }
        }
    }
    if i == toks.len() {
        return Err((
            "hotpath::gate: expected a function declaration".to_string(),
            Span::call_site(),
        ));
    }
    i += 1;
    let (name, name_span) = match toks.get(i) {
        Some(TokenTree::Ident(id)) => (id.to_string(), id.span()),
        _ => {
            return Err((
                "hotpath::gate: expected the function name after `fn`".to_string(),
                Span::call_site(),
            ))
        }
    };
    i += 1;
    let args = match toks.get(i) {
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => g.clone(),
        _ => {
            return Err((
                "hotpath::gate: expected `(args)` after the function name".to_string(),
                name_span,
            ))
        }
    };
    i += 1;
    if let Some(TokenTree::Punct(p)) = toks.get(i) {
        if p.as_char() == '<' {
            return Err((
                "hotpath::gate: generic functions are not supported yet \
                 (gates are per-monomorphization in a future change)"
                    .to_string(),
                p.span(),
            ));
        }
    }
    let mut ret_ts = TokenStream::new();
    while i < toks.len() {
        match &toks[i] {
            TokenTree::Ident(id) if id.to_string() == "where" => {
                return Err((
                    "hotpath::gate: where-clauses are not supported yet".to_string(),
                    id.span(),
                ))
            }
            TokenTree::Group(g) if g.delimiter() == Delimiter::Brace => {
                return Ok(FnParts {
                    prefix: prefix_str,
                    name,
                    args,
                    ret: ret_ts,
                    body: g.clone(),
                    name_span,
                });
            }
            t => {
                ret_ts.extend([t.clone()]);
                i += 1;
            }
        }
    }
    Err((
        "hotpath::gate: expected the function body `{ .. }`".to_string(),
        name_span,
    ))
}
