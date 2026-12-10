//! Properties over generated profiles and strings (`sbpl_check::arb`).

use proptest::prelude::*;
use proptest::sample::Index;
use sbpl::diff::{diff, Privilege, RuleDiff};
use sbpl::format::{format, FormatOptions, Style};
use sbpl::ops::{
    analyze, decode_plain_body, decode_regex_body, quote, quote_regex, try_quote, Effect, ValueKind,
};
use sbpl::syntax::TokenKind;
use sbpl_check::arb;
use sbpl_check::{check, format_invariants, rule_signatures, FRAGMENTS};

fn compare(old: &str, new: &str) -> RuleDiff {
    diff(&analyze(&sbpl::parse(old)), &analyze(&sbpl::parse(new)))
}

fn mirror(privilege: Privilege) -> Privilege {
    match privilege {
        Privilege::Increased => Privilege::Decreased,
        Privilege::Decreased => Privilege::Increased,
        same => same,
    }
}

proptest! {
    // ----- syntax and analysis

    /// The analysis sees exactly the rules the text was rendered from.
    #[test]
    fn analysis_matches_the_model(
        model in arb::profile(arb::filter()),
        layout in arb::commented_layout(),
    ) {
        let tree = sbpl::parse(&model.render(&layout));
        prop_assert!(!tree.has_errors(), "{:?}", tree.diagnostics);
        let analysis = analyze(&tree);
        prop_assert!(analysis.diagnostics.is_empty(), "{:?}", analysis.diagnostics);
        prop_assert_eq!(analysis.rules.len(), model.rules.len());
        for (got, want) in analysis.rules.iter().zip(&model.rules) {
            prop_assert_eq!(got.effect, want.effect);
            prop_assert_eq!(got.default, want.is_default());
            let operations: Vec<_> = got.operations.iter().map(|o| o.name.as_str()).collect();
            prop_assert_eq!(&operations, &want.operations);
            let filters: Vec<_> = got.filters.iter().map(|f| f.name.as_str()).collect();
            let wanted: Vec<_> = want.filters.iter().map(arb::Filter::name).collect();
            prop_assert_eq!(filters, wanted);
            prop_assert_eq!(got.modifiers.len(), usize::from(want.report));
        }
    }

    /// Layout, comments included, carries no meaning.
    #[test]
    fn signatures_do_not_depend_on_layout(
        model in arb::profile(arb::filter()),
        layout in arb::commented_layout(),
    ) {
        prop_assert_eq!(
            rule_signatures(&sbpl::parse(&model.render(&layout))),
            rule_signatures(&sbpl::parse(&model.source()))
        );
    }

    // ----- formatting

    /// Canonical output is a function of the tokens alone.
    #[test]
    fn canonical_output_does_not_depend_on_layout(
        model in arb::profile(arb::filter()),
        a in arb::blank_layout(),
        b in arb::blank_layout(),
        indent in 1usize..9,
        width in 20usize..160,
    ) {
        let options = FormatOptions { style: Style::Canonical, indent, width };
        prop_assert_eq!(
            format(&sbpl::parse(&model.render(&a)), options),
            format(&sbpl::parse(&model.render(&b)), options)
        );
    }

    #[test]
    fn formatting_keeps_its_invariants_under_any_options(
        model in arb::profile(arb::filter()),
        layout in arb::commented_layout(),
        canonical in any::<bool>(),
        indent in 0usize..12,
        width in 0usize..200,
    ) {
        let style = if canonical { Style::Canonical } else { Style::Preserve };
        let tree = sbpl::parse(&model.render(&layout));
        let broken = format_invariants(&tree, FormatOptions { style, indent, width });
        prop_assert!(broken.is_empty(), "{:?}", broken);
    }

    /// Fragment soup: total, lossless and stable on any input.
    #[test]
    fn any_input_keeps_every_invariant(
        pieces in proptest::collection::vec(proptest::sample::select(FRAGMENTS), 0..24),
    ) {
        let violations = check(&pieces.concat());
        prop_assert!(violations.is_empty(), "{:?}", violations);
    }

    // ----- quoting

    /// A quoted string is one token that the analysis reads back unchanged.
    #[test]
    fn quoted_text_survives_the_whole_stack(text in arb::text()) {
        let quoted = quote(&text);
        prop_assert_eq!(&decode_plain_body(&quoted[1..quoted.len() - 1]), &text);

        let source = format!("(allow file-read* (literal {quoted}))");
        let tree = sbpl::parse(&source);
        prop_assert!(!tree.has_errors());
        let strings: Vec<_> = tree.tokens().iter().filter(|t| t.kind == TokenKind::Str).collect();
        prop_assert_eq!(strings.len(), 1);
        prop_assert_eq!(strings[0].text(&source), &quoted);
        let analysis = analyze(&tree);
        match &analysis.rules[0].filters[0].args[0].kind {
            ValueKind::String(value) => prop_assert_eq!(&value.decoded, &text),
            other => prop_assert!(false, "{:?}", other),
        }
    }

    #[test]
    fn quoted_regex_is_one_token_with_the_same_pattern(text in arb::text()) {
        // `\n`, `\r` and `\t` stay escapes for the regex engine to read.
        let pattern = text.replace(['\n', '\r', '\t'], "");
        let quoted = quote_regex(&pattern);
        let tree = sbpl::parse(&quoted);
        prop_assert!(!tree.has_errors());
        prop_assert_eq!(tree.tokens().len(), 1);
        prop_assert_eq!(tree.tokens()[0].kind, TokenKind::Regex);
        prop_assert_eq!(decode_regex_body(&quoted[2..quoted.len() - 1]), pattern);
    }

    /// `try_quote` refuses exactly the ASCII control characters, at the first.
    #[test]
    fn try_quote_refuses_exactly_control_characters(text in arb::text()) {
        let control = text.char_indices().find(|(_, c)| c.is_ascii_control());
        match (try_quote(&text), control) {
            (Ok(quoted), None) => prop_assert_eq!(quoted, quote(&text)),
            (Err(err), Some(first)) => prop_assert_eq!((err.offset, err.character), first),
            (got, want) => prop_assert!(false, "{:?} vs {:?}", got, want),
        }
    }

    // ----- diff

    #[test]
    fn order_matters_only_between_effects(
        model in arb::profile(arb::filter()),
        same_effect in any::<bool>(),
        layout in arb::commented_layout(),
        picks in proptest::collection::vec(any::<Index>(), 7),
    ) {
        let mut model = model;
        if same_effect {
            model.rules.iter_mut().for_each(|rule| rule.effect = Effect::Allow);
        }
        let mut shuffled = model.clone();
        for pick in picks {
            if !shuffled.rules.is_empty() {
                let rule = shuffled.rules.remove(pick.index(shuffled.rules.len()));
                shuffled.rules.push(rule);
            }
        }
        let result = compare(&model.source(), &shuffled.render(&layout));
        prop_assert_eq!(result.unchanged, model.rules.len());
        prop_assert_eq!(result.total_changes(), result.reordered.len());
        prop_assert_eq!(result.is_empty(), result.privilege == Privilege::Unchanged);
        if same_effect {
            prop_assert!(result.is_empty());
        }
    }

    /// Every rule of both sides is accounted for, and swapping the sides
    /// swaps the answer.
    #[test]
    fn diff_counts_add_up_and_mirror(
        a in arb::profile(arb::matchable_filter()),
        b in arb::profile(arb::matchable_filter()),
    ) {
        let ab = compare(&a.source(), &b.source());
        prop_assert_eq!(ab.unchanged + ab.changed.len() + ab.removed.len(), a.rules.len());
        prop_assert_eq!(ab.unchanged + ab.changed.len() + ab.added.len(), b.rules.len());

        let ba = compare(&b.source(), &a.source());
        prop_assert_eq!(ab.unchanged, ba.unchanged);
        prop_assert_eq!(ab.changed.len(), ba.changed.len());
        prop_assert_eq!(ab.added.len(), ba.removed.len());
        prop_assert_eq!(ab.reordered.len(), ba.reordered.len());
        prop_assert_eq!(mirror(ab.privilege), ba.privilege);
    }
}
