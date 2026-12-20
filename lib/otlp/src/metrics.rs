// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! OTLP metrics/v1: a single integer point per cumulative Sum or Gauge.
use super::{Buffer, Error, MAX_BATCH, Value, fixed64, number};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Measure {
    Sum(u64),
    Gauge(u64),
}

pub fn encode(
    out: &mut [u8],
    service: &str,
    process: &str,
    start: u64,
    now: u64,
    points: &[(&str, Measure)],
) -> Result<usize, Error> {
    if start == 0 || now < start {
        return Err(Error::ReversedTime);
    }
    if points.is_empty() || points.len() > 32 {
        return Err(Error::BatchFull);
    }
    let capacity = out.len().min(MAX_BATCH);
    let mut batch = Buffer {
        data: &mut out[..capacity],
        pos: 0,
    };
    batch.message(1, |rm| {
        rm.message(1, |r| {
            r.attribute(1, ("service.name", Value::Text(service)))?;
            r.attribute(1, ("process.executable.name", Value::Text(process)))
        })?;
        rm.message(2, |scope| {
            scope.message(1, |s| s.text(1, "stafeto.counters"))?;
            for &(name, measure) in points {
                let (field, value) = match measure {
                    Measure::Sum(n) => (7, n),
                    Measure::Gauge(n) => (5, n),
                };
                scope.message(2, |m| {
                    m.text(1, name)?;
                    m.message(field, |series| {
                        series.message(1, |p| {
                            if field == 7 {
                                fixed64(p, 2, start);
                            }
                            fixed64(p, 3, now);
                            fixed64(p, 6, value.min(i64::MAX as u64));
                            Ok(())
                        })?;
                        if field == 7 {
                            number(series, 2, 2);
                            number(series, 3, 1);
                        }
                        Ok(())
                    })
                })?;
            }
            Ok(())
        })
    })?;
    Ok(batch.pos)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cumulative_and_instant_values() {
        let mut buf = [0; 512];
        let points = [("lost", Measure::Sum(123)), ("pending", Measure::Gauge(7))];
        let n = encode(&mut buf, "sample", "traced", 1, 9, &points).unwrap();
        let data = crate::decode::metrics(&buf[..n]).unwrap();
        assert_eq!((&*data.service, &*data.process), ("sample", "traced"));
        assert_eq!(data.points[0], ("lost".into(), 1, 9, Measure::Sum(123)));
        assert_eq!(data.points[1], ("pending".into(), 0, 9, Measure::Gauge(7)));
        for i in 0..n {
            assert!(crate::decode::metrics(&buf[..i]).is_err());
        }
        assert_eq!(
            encode(&mut buf[..n - 1], "sample", "traced", 1, 9, &points),
            Err(Error::BatchFull)
        );
    }
}
