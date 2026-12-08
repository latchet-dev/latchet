// Copyright (c) 2018 The quinn Developers. Licensed under MIT OR Apache-2.0.
// Taken from quinn-proto 0.11.19 (src/congestion/bbr/min_max.rs), which is
// based on Google code released under a BSD license:
// https://groups.google.com/forum/#!topic/bbr-dev/3RTgkzi5ZD8

//! Kathleen Nichols' windowed max filter: tracks the best, second best and
//! third best value over a window of rounds in constant space, so a maximum
//! that is no longer refreshed falls out once the window has passed.

#[derive(Copy, Clone, Debug)]
pub(super) struct MinMax {
    /// Window length in rounds.
    window: u64,
    samples: [MinMaxSample; 3],
}

impl MinMax {
    pub(super) fn get(&self) -> u64 {
        self.samples[0].value
    }

    pub(super) fn reset(&mut self) {
        self.samples.fill(MinMaxSample::default());
    }

    pub(super) fn update_max(&mut self, current_round: u64, measurement: u64) {
        let sample = MinMaxSample {
            time: current_round,
            value: measurement,
        };

        if self.samples[0].value == 0
            || sample.value >= self.samples[0].value
            || sample.time - self.samples[2].time > self.window
        {
            // A new maximum, or nothing left in the window: earlier samples
            // can never be the answer again.
            self.samples.fill(sample);
            return;
        }

        if sample.value >= self.samples[1].value {
            self.samples[2] = sample;
            self.samples[1] = sample;
        } else if sample.value >= self.samples[2].value {
            self.samples[2] = sample;
        }

        self.subwin_update(sample);
    }

    fn subwin_update(&mut self, sample: MinMaxSample) {
        let dt = sample.time - self.samples[0].time;
        if dt > self.window {
            // The best sample left the window: promote the second and third
            // choices. The second may be outside the window too (the entry
            // check only guaranteed the third was inside), so do it twice.
            self.samples[0] = self.samples[1];
            self.samples[1] = self.samples[2];
            self.samples[2] = sample;
            if sample.time - self.samples[0].time > self.window {
                self.samples[0] = self.samples[1];
                self.samples[1] = self.samples[2];
                self.samples[2] = sample;
            }
        } else if self.samples[1].time == self.samples[0].time && dt > self.window / 4 {
            // A quarter window without a new best: take a second choice from
            // the second quarter.
            self.samples[2] = sample;
            self.samples[1] = sample;
        } else if self.samples[2].time == self.samples[1].time && dt > self.window / 2 {
            // Half a window without a new best: take a third choice from the
            // second half.
            self.samples[2] = sample;
        }
    }
}

impl Default for MinMax {
    fn default() -> Self {
        Self {
            window: 10,
            samples: [MinMaxSample::default(); 3],
        }
    }
}

#[derive(Debug, Copy, Clone, Default)]
struct MinMaxSample {
    /// Round number, not a timestamp.
    time: u64,
    value: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_maximum_expires_after_the_window() {
        let round = 25;
        let mut min_max = MinMax::default();
        min_max.update_max(round + 1, 100);
        assert_eq!(100, min_max.get());
        min_max.update_max(round + 3, 120);
        assert_eq!(120, min_max.get());
        min_max.update_max(round + 5, 160);
        assert_eq!(160, min_max.get());
        min_max.update_max(round + 7, 100);
        assert_eq!(160, min_max.get());
        min_max.update_max(round + 10, 100);
        assert_eq!(160, min_max.get());
        min_max.update_max(round + 14, 100);
        assert_eq!(160, min_max.get());
        min_max.update_max(round + 16, 100);
        assert_eq!(100, min_max.get());
        min_max.update_max(round + 18, 130);
        assert_eq!(130, min_max.get());
    }
}
