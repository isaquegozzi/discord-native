//! Small, bounded, display-only parser for received message text.
//! Markup never creates HTML, fetches resources, or triggers a URL by itself.

pub const MAX_DISPLAY_BYTES: usize = 16_384;
const MAX_BLOCKS: usize = 160;
const MAX_SPANS: usize = 512;
const HIDDEN: &str = "[spoiler oculto]";

#[derive(Debug, PartialEq)]
pub enum Inline<'a> {
    Text(&'a str),
    Bold(&'a str),
    Code(&'a str),
    Link { label: &'a str, url: &'a str },
    Spoiler { ordinal: usize, content: &'a str },
    Mention(&'a str),
}

#[derive(Debug, PartialEq)]
pub enum Block<'a> {
    Text(Vec<Inline<'a>>),
    Quote(Vec<Inline<'a>>),
    Code(String),
    Truncated,
}

fn visible_prefix(input: &str) -> (&str, bool) {
    if input.len() <= MAX_DISPLAY_BYTES {
        return (input, false);
    }
    let mut end = MAX_DISPLAY_BYTES;
    while !input.is_char_boundary(end) {
        end -= 1;
    }
    (&input[..end], true)
}

fn escaped(bytes: &[u8], at: usize) -> bool {
    let mut index = at;
    while index > 0 && bytes[index - 1] == b'\\' {
        index -= 1;
    }
    (at - index) % 2 != 0
}
fn next_unescaped_delimiter(input: &str, mut from: usize) -> Option<usize> {
    while let Some(offset) = input[from..].find("||") {
        let at = from + offset;
        if !escaped(input.as_bytes(), at) { return Some(at); }
        from = at + 2;
    }
    None
}
fn prefix_limit(input: &str, budget: usize) -> &str {
    let mut end = input.len().min(budget);
    while !input.is_char_boundary(end) { end -= 1; }
    &input[..end]
}

/// Mask text for snippets, notifications, replies and search results.
/// An unfinished spoiler masks the remainder, so malformed input fails closed.
/// This is linear in the input length, including long Unicode messages.
pub fn mask_spoilers(input: &str) -> String {
    let mut result = String::with_capacity(input.len().min(MAX_DISPLAY_BYTES));
    let mut cursor = 0;
    let bytes = input.as_bytes();
    while let Some(relative) = input[cursor..].find("||") {
        let open = cursor + relative;
        if escaped(bytes, open) {
            result.push_str(&input[cursor..open + 2]);
            cursor = open + 2;
            continue;
        }
        result.push_str(&input[cursor..open]);
        result.push_str(HIDDEN);
        cursor = open + 2;
        loop {
            match input[cursor..].find("||") {
                Some(relative) => {
                    let close = cursor + relative;
                    cursor = close + 2;
                    if !escaped(bytes, close) {
                        break;
                    }
                }
                None => return result,
            }
        }
    }
    result.push_str(&input[cursor..]);
    result
}

/// URLs are actionable only after a direct click in the UI. Reject executable
/// schemes, credentials, control characters and overlong links.
pub fn safe_url(candidate: &str) -> bool {
    if candidate.len() > 2048
        || candidate.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return false;
    }
    let Ok(url) = url::Url::parse(candidate) else { return false };
    matches!(url.scheme(), "https" | "http")
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
}

/// Local only. A reveal is scoped to account, channel, session epoch, content
/// revision, message and the individual spoiler/attachment. No remote action.
#[derive(Default)]
pub struct RevealLedger {
    scope: Option<(String, String, Option<u64>)>,
    visible: std::collections::HashSet<(String, u64, String)>,
    generation: u64,
}
impl RevealLedger {
    pub fn scope(&mut self, account: &str, channel: &str, epoch: Option<u64>) {
        if self.scope.as_ref().is_none_or(|scope|
            scope.0 != account || scope.1 != channel || scope.2 != epoch
        ) {
            self.visible.clear();
            self.scope = Some((account.to_owned(), channel.to_owned(), epoch));
            self.generation = self.generation.wrapping_add(1);
        }
    }
    pub fn clear(&mut self) {
        if self.scope.is_some() || !self.visible.is_empty() {
            self.generation = self.generation.wrapping_add(1);
        }
        self.scope = None;
        self.visible.clear();
    }
    pub fn generation(&self) -> u64 { self.generation }
    pub fn revealed(&self, message: &str, revision: u64, key: &str) -> bool {
        self.visible.contains(&(message.to_owned(), revision, key.to_owned()))
    }
    pub fn reveal(&mut self, message: &str, revision: u64, key: &str) {
        if self.scope.is_none() { return; }
        if self.visible.len() >= 128 { self.visible.clear(); }
        if self.visible.insert((message.to_owned(), revision, key.to_owned())) {
            self.generation = self.generation.wrapping_add(1);
        }
    }
}

fn push_text<'a>(parts: &mut Vec<Inline<'a>>, input: &'a str, from: usize, to: usize) {
    if from < to && parts.len() < MAX_SPANS {
        parts.push(Inline::Text(&input[from..to]));
    }
}

fn parse_inline<'a>(input: &'a str, spoiler: &mut usize) -> Vec<Inline<'a>> {
    let bytes = input.as_bytes();
    let mut result = Vec::new();
    let mut cursor = 0;
    let mut plain_start = 0;
    while cursor < bytes.len() && result.len() + 2 < MAX_SPANS {
        let tail = &input[cursor..];
        if bytes[cursor] == b'\\' && cursor + 1 < bytes.len() {
            // Keep escaped markers literal. UTF-8 continuation bytes are
            // skipped as text; all delimiter bytes are ASCII boundaries.
            cursor += if bytes[cursor + 1].is_ascii() { 2 } else { 1 };
            continue;
        }
        let marker = if tail.starts_with("||") {
            let end = next_unescaped_delimiter(input,cursor+2);
            // A dangling opener also remains hidden until the end of input.
            Some((end.map_or(bytes.len(), |end| end + 2), 0u8, end))
        } else if tail.starts_with("**") {
            prefix_limit(&tail[2..],2048).find("**").map(|at| (cursor + 2 + at + 2, 1, None))
        } else if tail.starts_with('`') {
            prefix_limit(&tail[1..],2048).find('`').map(|at| (cursor + 1 + at + 1, 2, None))
        } else if tail.starts_with('[') {
            prefix_limit(&tail[1..],256).find("](").and_then(|at| {
                let url_start = cursor + at + 3;
                prefix_limit(&input[url_start..],2048).find(')').map(|end| (url_start + end + 1, 3, Some(url_start)))
            })
        } else if tail.starts_with("https://") || tail.starts_with("http://") {
            let bounded=prefix_limit(tail,2050);
            let end = bounded.find(|ch: char| ch.is_whitespace() || matches!(ch, '<'|'>'|'"'|'\''|'('))
                .unwrap_or(bounded.len());
            let mut url_end = cursor + end;
            while url_end > cursor && matches!(bytes[url_end-1], b'.'|b','|b';'|b'!'|b'?'|b')') {
                url_end -= 1;
            }
            Some((url_end, 4, None))
        } else if tail.starts_with("<@") {
            prefix_limit(tail,70).find('>').map(|at| (cursor + at + 1, 5, None))
        } else if (tail.starts_with("@everyone") || tail.starts_with("@here"))
            && (cursor==0 || bytes[cursor-1].is_ascii_whitespace()) {
            let end=cursor+if tail.starts_with("@everyone"){9}else{5};
            (end==bytes.len() || !bytes[end].is_ascii_alphanumeric()).then_some((end,6,None))
        } else {
            None
        };
        if let Some((end, kind, detail)) = marker.filter(|(end,_,_)| *end > cursor) {
            let accepted = match kind {
                // Nested formatting is intentionally unsupported. Let the
                // scanner reach the inner spoiler and create its own reveal
                // button rather than swallowing it in an unrevealable label.
                1 => !input[cursor+2..end-2].contains("||"),
                3 => {
                    let start = detail.expect("url offset");
                    safe_url(&input[start..end-1]) && start > cursor+1
                        && !input[cursor+1..start-2].contains("||")
                }
                4 => safe_url(&input[cursor..end]),
                5 => {
                    let id = input[cursor+2..end-1].trim_start_matches(['!', '&']);
                    !id.is_empty() && id.len() <= 32 && id.bytes().all(|ch| ch.is_ascii_digit())
                }
                _ => true,
            };
            if accepted {
                push_text(&mut result, input, plain_start, cursor);
                let span = match kind {
                    0 => {
                        let content = detail.map_or(&input[cursor+2..], |close| &input[cursor+2..close]);
                        let ordinal = *spoiler;
                        *spoiler = spoiler.saturating_add(1);
                        Inline::Spoiler { ordinal, content }
                    }
                    1 => Inline::Bold(&input[cursor+2..end-2]),
                    2 => Inline::Code(&input[cursor+1..end-1]),
                    3 => {
                        let start = detail.expect("url offset");
                        Inline::Link { label: &input[cursor+1..start-2], url: &input[start..end-1] }
                    }
                    4 => Inline::Link { label: &input[cursor..end], url: &input[cursor..end] },
                    5 => Inline::Mention(input[cursor..end].trim_start_matches("<@").trim_end_matches('>')),
                    _ => Inline::Mention(&input[cursor+1..end]),
                };
                result.push(span);
                cursor = end;
                plain_start = end;
                continue;
            }
        }
        cursor += 1;
        while cursor < bytes.len() && !input.is_char_boundary(cursor) {
            cursor += 1;
        }
    }
    // After the span budget, keep the entire remaining input as literal
    // text. Omitting the suffix loses received content; rendering it without
    // additional markup is bounded, and the UI still masks spoiler markers.
    push_text(&mut result, input, plain_start, input.len());
    result
}
fn spoiler_open_after(text: &str, mut open: bool) -> bool {
    let mut start = 0;
    while let Some(relative) = text[start..].find("||") {
        let at = start + relative;
        if !escaped(text.as_bytes(), at) { open = !open; }
        start = at + 2;
    }
    open
}

/// Bounded work and allocations even if the received content is malicious.
pub fn parse(input: &str) -> Vec<Block<'_>> {
    let (input, shortened) = visible_prefix(input);
    let mut blocks = Vec::new();
    let mut fence: Option<String> = None;
    let mut spoiler = 0;
    let mut offset = 0;
    // Preserve slices across newlines while a spoiler is open. Splitting into
    // individually parsed lines would expose the second line of ||secret\ntext||.
    let mut pending: Option<(usize, bool)> = None;
    let mut open_spoiler = false;
    for raw in input.split_inclusive('\n') {
        if blocks.len() >= MAX_BLOCKS {
            break;
        }
        let line = raw.trim_end_matches('\n').trim_end_matches('\r');
        let end = offset + raw.len();
        if let Some((start, quoted)) = pending {
            open_spoiler = spoiler_open_after(raw, open_spoiler);
            if !open_spoiler {
                let spans = parse_inline(&input[start..end], &mut spoiler);
                blocks.push(if quoted { Block::Quote(spans) } else { Block::Text(spans) });
                pending = None;
            }
            offset = end;
            continue;
        }
        if line.starts_with("```") {
            if let Some(code) = fence.take() {
                blocks.push(Block::Code(mask_spoilers(&code)));
            } else {
                fence = Some(String::new());
            }
            offset = end;
            continue;
        }
        if let Some(code) = fence.as_mut() {
            if code.len() + raw.len() <= MAX_DISPLAY_BYTES {
                code.push_str(raw);
            }
        } else {
            let quote = line.starts_with("> ");
            let content_start = offset + if quote { 2 } else { 0 };
            if spoiler_open_after(&input[content_start..end], false) {
                pending = Some((content_start, quote));
                open_spoiler = true;
            } else {
                let spans = parse_inline(&input[content_start..offset+line.len()], &mut spoiler);
                blocks.push(if quote { Block::Quote(spans) } else { Block::Text(spans) });
            }
        }
        offset = end;
    }
    if let Some((start, quoted)) = pending {
        if blocks.len() < MAX_BLOCKS {
            let spans = parse_inline(&input[start..offset], &mut spoiler);
            blocks.push(if quoted { Block::Quote(spans) } else { Block::Text(spans) });
        }
    }
    if let Some(code) = fence {
        if blocks.len() < MAX_BLOCKS { blocks.push(Block::Code(mask_spoilers(&code))); }
    }
    if shortened || offset < input.len() || blocks.len() >= MAX_BLOCKS {
        blocks.push(Block::Truncated);
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snippets_hide_unicode_and_malformed_spoilers() {
        assert_eq!(mask_spoilers("olá ||🔐 segredo|| fim"), "olá [spoiler oculto] fim");
        assert_eq!(mask_spoilers("prefixo ||sem fechar 🔥"), "prefixo [spoiler oculto]");
        assert_eq!(mask_spoilers(r"visível \||escapado"), r"visível \||escapado");
        let hostile = format!("||{}||", "🦀".repeat(6000));
        assert_eq!(mask_spoilers(&hostile), HIDDEN);
        assert_eq!(mask_spoilers(r"||segredo \|| ainda secreto|| fim"), "[spoiler oculto] fim");
    }
    #[test]
    fn parse_markup_with_real_spoiler_ordinals_and_code_fences() {
        let blocks = parse("**olá** `x()` ||segredo||\n> citação\n```rs\nprintln!(\"x\");\n```\n||outro||");
        assert!(matches!(&blocks[0], Block::Text(parts) if parts.iter().any(|p|matches!(p,Inline::Spoiler{ordinal:0,content:"segredo"}))));
        assert!(matches!(&blocks[1], Block::Quote(_)));
        assert!(matches!(&blocks[2], Block::Code(code) if code.contains("println!")));
        assert!(matches!(&blocks[3], Block::Text(parts) if parts.iter().any(|p|matches!(p,Inline::Spoiler{ordinal:1,content:"outro"}))));
    }
    #[test]
    fn escaped_closing_delimiter_does_not_reveal_partial_spoiler() {
        let blocks=parse(r"||segredo \|| ainda secreto|| visível");
        let Block::Text(parts)=&blocks[0] else{panic!("text");};
        assert!(matches!(parts.first(),Some(Inline::Spoiler{content:r"segredo \|| ainda secreto",..})));
        assert!(matches!(parts.last(),Some(Inline::Text(" visível"))));
    }
    #[test]
    fn multiline_spoiler_remains_one_hidden_span_until_explicit_reveal() {
        let blocks=parse("antes ||segredo\nsegunda linha oculta|| depois\nfinal");
        let Block::Text(first)=&blocks[0] else{panic!("text");};
        assert!(first.iter().any(|span|matches!(span,Inline::Spoiler{ordinal:0,content:"segredo\nsegunda linha oculta",..})));
        assert!(first.iter().any(|span|matches!(span,Inline::Text(" depois\n"))));
        assert!(matches!(&blocks[1],Block::Text(parts) if parts.iter().any(|span|matches!(span,Inline::Text("final")))));
        let blocks=parse("prefixo ||secreto\ncontinua sem fechar");
        let Block::Text(parts)=&blocks[0] else{panic!("text");};
        assert!(parts.iter().any(|span|matches!(span,Inline::Spoiler{content:"secreto\ncontinua sem fechar",..})));
    }
    #[test]
    fn code_fences_mask_spoilers_as_literal_display_until_supported() {
        let blocks=parse("```\n||proibido||\n```");
        assert!(matches!(&blocks[0],Block::Code(value) if value.contains("[spoiler oculto]") && !value.contains("proibido")));
    }
    #[test]
    fn exceeding_inline_span_budget_preserves_unparsed_suffix_as_text() {
        let body=format!("{}fim visível", "**x**".repeat(550));
        let blocks=parse(&body);
        let Block::Text(parts)=&blocks[0] else {panic!("text");};
        assert!(matches!(parts.last(),Some(Inline::Text(tail)) if tail.ends_with("fim visível")));
        assert!(parts.len() <= MAX_SPANS);
    }
    #[test]
    fn nested_spoilers_are_revealable_even_when_bold_or_link_markers_surround_them() {
        let blocks=parse("**veja ||segredo||** [link ||oculto||](https://example.com)");
        let Block::Text(parts)=&blocks[0] else {panic!("text")};
        assert!(parts.iter().any(|part|matches!(part,Inline::Spoiler{ordinal:0,content:"segredo"})));
        assert!(parts.iter().any(|part|matches!(part,Inline::Spoiler{ordinal:1,content:"oculto"})));
        assert!(!parts.iter().any(|part|matches!(part,Inline::Bold(value) if value.contains("segredo"))));
        assert!(!parts.iter().any(|part|matches!(part,Inline::Link{label,..} if label.contains("oculto"))));
    }
    #[test]
    fn only_explicit_http_links_and_numeric_mentions_are_typed() {
        let blocks = parse("[seguro](https://example.com/a) javascript:alert(1) <@123> <@&987> <@foo> [ruim](https://u:p@example.com)");
        let Block::Text(spans) = &blocks[0] else {panic!("text");};
        assert!(spans.iter().any(|s|matches!(s,Inline::Link{label:"seguro",..})));
        assert!(spans.iter().any(|s|matches!(s,Inline::Mention("123"))));
        assert!(spans.iter().any(|s|matches!(s,Inline::Mention("&987"))));
        assert!(!spans.iter().any(|s|matches!(s,Inline::Link{label:"ruim",..})));
        assert!(!safe_url("file:///etc/passwd"));
        assert!(!safe_url("https://example.com\nmalicious"));
    }
    #[test]
    fn everyone_is_typed_but_does_not_assume_metadata() {
        let blocks=parse("texto @everyone e @here; user@everyone");
        let Block::Text(parts)=&blocks[0] else {panic!("text")};
        assert!(parts.iter().any(|span|matches!(span,Inline::Mention("everyone"))));
        assert!(parts.iter().any(|span|matches!(span,Inline::Mention("here"))));
        assert!(parts.iter().any(|span|matches!(span,Inline::Text(value) if value.contains("user@everyone"))));
    }
    #[test]
    fn huge_unicode_is_bounded_without_unsafe_slicing() {
        let content = format!("{}||privado||", "é".repeat(20_000));
        let blocks = parse(&content);
        assert!(matches!(blocks.last(), Some(Block::Truncated)));
        assert!(blocks.len() < MAX_BLOCKS+2);
    }
    #[test]
    fn reveals_clear_on_account_channel_and_epoch_changes() {
        let mut ledger = RevealLedger::default();
        ledger.scope("a","c",Some(4));
        ledger.reveal("m",3,"span:0");
        assert!(ledger.revealed("m",3,"span:0"));
        assert!(!ledger.revealed("m",4,"span:0"));
        assert!(!ledger.revealed("m",3,"span:1"));
        ledger.scope("a","d",Some(4));
        assert!(!ledger.revealed("m",3,"span:0"));
        ledger.reveal("m",3,"span:0");
        ledger.scope("a","d",Some(5));
        assert!(!ledger.revealed("m",3,"span:0"));
        ledger.reveal("m",3,"span:0");
        ledger.scope("b","d",Some(5));
        assert!(!ledger.revealed("m",3,"span:0"));
        assert!(ledger.generation() >= 7);
    }
}
