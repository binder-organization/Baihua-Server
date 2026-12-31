use std::collections::HashMap;
use std::sync::LazyLock;

pub(super) const EMOJI: &str = include_str!("unicode-16.txt");
static CANONICAL_EMOJI: LazyLock<HashMap<&str, &str>> = LazyLock::new(|| {
    EMOJI
        .lines()
        .map(|emoji| (emoji, emoji))
        .chain(
            include_str!("aliases-16.txt")
                .lines()
                .filter_map(|line| line.split_once('\t')),
        )
        .collect()
});

pub(super) fn canonical(emoji: &str) -> Option<&'static str> {
    (emoji.len() <= 64)
        .then(|| CANONICAL_EMOJI.get(emoji).copied())
        .flatten()
}
