use std::path::PathBuf;
use std::sync::Mutex;

use crate::fragment::FragmentConfig;

pub(crate) struct Pattern {
    pub name: &'static str,
    size: (usize, usize),
    delay_ms: (u64, u64),
}

pub(crate) const PATTERNS: [Pattern; 4] = [
    Pattern { name: "fine", size: (16, 32), delay_ms: (2, 10) },
    Pattern { name: "coarse", size: (180, 420), delay_ms: (10, 30) },
    Pattern { name: "burst", size: (40, 90), delay_ms: (0, 0) },
    Pattern { name: "slow", size: (60, 140), delay_ms: (25, 60) },
];

pub(crate) const WHOLE_HELLO_GRACE: std::time::Duration = std::time::Duration::from_millis(250);

const MISSES_BEFORE_REPLACING: u32 = 3;

impl Pattern {
    fn config(&self) -> FragmentConfig {
        FragmentConfig {
            enabled: true,
            size_min: self.size.0,
            size_max: self.size.1,
            delay_min_ms: self.delay_ms.0,
            delay_max_ms: self.delay_ms.1,
        }
    }
}

pub(crate) struct Pick {
    pub index: usize,
    pub config: FragmentConfig,
}

#[derive(Default)]
struct Memory {
    remembered: Option<usize>,
    misses: u32,
    turn: usize,
}

impl Memory {
    fn next(&mut self) -> usize {
        let turn = self.turn;
        self.turn = turn.wrapping_add(1);
        match self.remembered {
            Some(remembered) if turn % 2 == 0 => remembered,
            Some(remembered) => {
                let rest: Vec<usize> = (0..PATTERNS.len()).filter(|index| *index != remembered).collect();
                rest[(turn / 2) % rest.len()]
            }
            None => turn % PATTERNS.len(),
        }
    }

    fn won(&mut self, index: usize) -> bool {
        if self.remembered == Some(index) {
            self.misses = 0;
            return false;
        }
        if self.remembered.is_some() && self.misses < MISSES_BEFORE_REPLACING {
            return false;
        }
        self.remembered = Some(index);
        self.misses = 0;
        true
    }

    fn lost(&mut self, index: usize) {
        if self.remembered == Some(index) {
            self.misses = self.misses.saturating_add(1);
        }
    }
}

struct State {
    file: Option<PathBuf>,
    memory: Memory,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn index_of(name: &str) -> Option<usize> {
    PATTERNS.iter().position(|pattern| pattern.name == name.trim())
}

pub(crate) fn configure(enabled: bool, memory_path: Option<&str>) {
    let Ok(mut state) = STATE.lock() else { return };
    if !enabled {
        *state = None;
        return;
    }
    let file = memory_path.map(str::trim).filter(|path| !path.is_empty()).map(PathBuf::from);
    if state.as_ref().is_some_and(|current| current.file == file) {
        return;
    }
    let remembered = file
        .as_ref()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|name| index_of(&name));
    crate::ffi::record_log(format!(
        "Adaptive shaping on: remembered={}",
        remembered.map_or("none", |index| PATTERNS[index].name)
    ));
    *state = Some(State { file, memory: Memory { remembered, ..Memory::default() } });
}

pub(crate) fn next() -> Option<Pick> {
    let mut state = STATE.lock().ok()?;
    let index = state.as_mut()?.memory.next();
    Some(Pick { index, config: PATTERNS[index].config() })
}

pub(crate) fn won(index: usize) {
    let Ok(mut state) = STATE.lock() else { return };
    let Some(state) = state.as_mut() else { return };
    if !state.memory.won(index) {
        return;
    }
    let name = PATTERNS[index].name;
    if let Some(path) = &state.file {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, name);
    }
    crate::ffi::record_log(format!("Adaptive shaping: pattern {name} completed the hello; remembered for this network"));
}

pub(crate) fn lost(index: usize) {
    if let Ok(mut state) = STATE.lock() {
        if let Some(state) = state.as_mut() {
            state.memory.lost(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pattern_gets_a_turn_while_nothing_is_remembered() {
        let mut memory = Memory::default();
        let seen: Vec<usize> = (0..PATTERNS.len()).map(|_| memory.next()).collect();
        assert_eq!(seen, vec![0, 1, 2, 3]);
    }

    #[test]
    fn the_remembered_pattern_takes_every_other_dial_and_the_rest_share_the_others() {
        let mut memory = Memory { remembered: Some(2), ..Memory::default() };
        let seen: Vec<usize> = (0..8).map(|_| memory.next()).collect();
        assert_eq!(seen, vec![2, 0, 2, 1, 2, 3, 2, 0]);
    }

    #[test]
    fn the_first_pattern_that_completes_is_remembered() {
        let mut memory = Memory::default();
        assert!(memory.won(1));
        assert_eq!(memory.remembered, Some(1));
        assert!(!memory.won(1));
    }

    #[test]
    fn a_working_remembered_pattern_is_not_replaced_by_another_that_also_completes() {
        let mut memory = Memory { remembered: Some(1), ..Memory::default() };
        memory.lost(1);
        memory.lost(1);
        assert!(!memory.won(3));
        assert_eq!(memory.remembered, Some(1));
    }

    #[test]
    fn a_pattern_that_stopped_completing_gives_way_to_one_that_does() {
        let mut memory = Memory { remembered: Some(1), ..Memory::default() };
        for _ in 0..MISSES_BEFORE_REPLACING {
            memory.lost(1);
        }
        assert!(memory.won(3));
        assert_eq!(memory.remembered, Some(3));
        assert_eq!(memory.misses, 0);
    }

    #[test]
    fn a_completed_dial_clears_the_misses_of_the_remembered_pattern() {
        let mut memory = Memory { remembered: Some(0), ..Memory::default() };
        memory.lost(0);
        memory.lost(0);
        memory.won(0);
        memory.lost(0);
        assert!(!memory.won(2));
    }

    #[test]
    fn a_failure_of_another_pattern_does_not_count_against_the_remembered_one() {
        let mut memory = Memory { remembered: Some(0), ..Memory::default() };
        for _ in 0..5 {
            memory.lost(2);
        }
        assert_eq!(memory.misses, 0);
    }

    #[test]
    fn saved_names_map_back_to_patterns_and_unknown_ones_are_ignored() {
        assert_eq!(index_of("coarse\n"), Some(1));
        assert_eq!(index_of("nope"), None);
    }

    #[test]
    fn every_pattern_splits_the_hello() {
        for pattern in &PATTERNS {
            let config = pattern.config();
            assert!(config.enabled);
            assert!(config.size_min >= 1 && config.size_min <= config.size_max);
            assert!(config.delay_min_ms <= config.delay_max_ms);
        }
    }
}
