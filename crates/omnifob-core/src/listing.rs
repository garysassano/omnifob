//! Following a provider's pages to the end, and no further: each page names
//! the next, and an answer that names one already read, or never stops,
//! would otherwise be followed for ever. A listing that does not finish is
//! an error rather than a shorter list, since what is missing from a list
//! is taken to be gone.

use std::collections::HashSet;

use crate::http::Unavailable;

/// More pages than any listing has: at the smallest page, 50 entries, they
/// hold the 50,000 accounts an AWS organization can have.
pub(crate) const MAX_PAGES: usize = 1000;

/// The pages of one listing read so far.
pub(crate) struct Pages {
    what: String,
    seen: HashSet<String>,
}

impl Pages {
    /// `what` names the listing in errors ("listing projects").
    pub fn new(what: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            seen: HashSet::new(),
        }
    }

    /// The page to read after this one, named by `next` (a token, a marker,
    /// a link), or `None` after the last. Fails for one already read.
    pub fn follow(&mut self, next: Option<String>) -> anyhow::Result<Option<String>> {
        let Some(next) = next.filter(|next| !next.is_empty()) else {
            return Ok(None);
        };
        if !self.seen.insert(next.clone()) {
            return Err(self.unfinished("the provider named the same page twice"));
        }
        if self.seen.len() >= MAX_PAGES {
            return Err(self.unfinished(&format!("it goes on after {MAX_PAGES} pages")));
        }
        Ok(Some(next))
    }

    /// [`Pages::follow`] where the answer says whether there is more, and
    /// `marker` names it.
    pub fn follow_marker(
        &mut self,
        more: bool,
        marker: Option<String>,
    ) -> anyhow::Result<Option<String>> {
        if !more {
            return Ok(None);
        }
        match marker.filter(|marker| !marker.is_empty()) {
            Some(marker) => self.follow(Some(marker)),
            None => Err(self.unfinished("there is more, but the provider did not say where")),
        }
    }

    /// The error for a listing that cannot be finished. What names the next
    /// page stays out of it: it may hold a session's secrets.
    pub fn unfinished(&self, why: &str) -> anyhow::Error {
        Unavailable::new(format!(
            "{} did not finish, so it was not used: {why}",
            self.what
        ))
        .into()
    }
}

/// An entry of a listing, told apart from the others by its ID.
pub(crate) trait Listed {
    fn id(&self) -> &str;
}

/// The entries of a listing in the order they came, each once: one can show
/// up on two pages when others are added or removed meanwhile.
pub(crate) struct Entries<T> {
    seen: HashSet<String>,
    pub all: Vec<T>,
}

impl<T: Listed> Entries<T> {
    pub fn new() -> Self {
        Self {
            seen: HashSet::new(),
            all: Vec::new(),
        }
    }

    /// Adds a page; returns whether it had an entry not seen before.
    pub fn add(&mut self, page: impl IntoIterator<Item = T>) -> bool {
        let before = self.all.len();
        for entry in page {
            if self.seen.insert(entry.id().to_string()) {
                self.all.push(entry);
            }
        }
        self.all.len() > before
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listing_ends_or_fails() {
        let next = |s: &str| Some(s.to_string());
        let mut pages = Pages::new("listing things");
        assert_eq!(pages.follow(next("a")).unwrap(), next("a"));
        assert_eq!(pages.follow(next("b")).unwrap(), next("b"));
        assert_eq!(pages.follow(next("")).unwrap(), None);
        assert_eq!(pages.follow(None).unwrap(), None);
        // Not only the page just read.
        let error = pages.follow(next("a")).unwrap_err().to_string();
        assert!(error.contains("listing things did not finish"), "{error}");

        let mut pages = Pages::new("listing things");
        assert_eq!(pages.follow_marker(false, next("m")).unwrap(), None);
        assert_eq!(pages.follow_marker(true, next("m")).unwrap(), next("m"));
        assert!(pages.follow_marker(true, None).is_err());

        let mut pages = Pages::new("listing things");
        let read = (0..).take_while(|i| pages.follow(next(&format!("p{i}"))).is_ok());
        // With the first page, which nothing named.
        assert_eq!(read.count() + 1, MAX_PAGES);
    }
}
