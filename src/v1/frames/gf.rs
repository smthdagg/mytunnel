//! GF(2^8) operations for v1 repair symbols and KEM shards. Inputs to the
//! decoder must already have passed packet authentication and size limits.
const fn tables() -> ([u8; 510], [u8; 256]) {
    let mut exp = [0; 510];
    let mut log = [0; 256];
    let mut n = 1u16;
    let mut i = 0;
    while i < 255 {
        exp[i] = n as u8;
        exp[i + 255] = n as u8;
        log[n as usize] = i as u8;
        n <<= 1;
        if n > 255 {
            n ^= 0x11d;
        }
        i += 1;
    }
    (exp, log)
}
static TABLES: ([u8; 510], [u8; 256]) = tables();

fn log(x: u8) -> usize {
    TABLES.1[x as usize] as usize
}

pub fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        TABLES.0[log(a) + log(b)]
    }
}
pub fn inv(x: u8) -> u8 {
    debug_assert_ne!(x, 0);
    TABLES.0[255 - log(x)]
}
pub fn coefficients(seed: u32, k: usize) -> Vec<u8> {
    let mut state = (u64::from(seed) << 1) | 1;
    (0..k)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state as u8).max(1)
        })
        .collect()
}

fn accumulate(out: &mut [u8], source: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    for (x, &y) in out.iter_mut().zip(source) {
        *x ^= mul(c, y);
    }
}

fn apply_symbol(out: &mut [u8], data: &[u8], coeff: u8) {
    accumulate(&mut out[..2], &(data.len() as u16).to_be_bytes(), coeff);
    accumulate(&mut out[2..], data, coeff);
}

pub fn encode(sources: &[Vec<u8>], seed: u32) -> Vec<u8> {
    let mut coded = vec![0; 2 + sources.iter().map(Vec::len).max().unwrap_or(0)];
    for (src, c) in sources.iter().zip(coefficients(seed, sources.len())) {
        apply_symbol(&mut coded, src, c);
    }
    coded
}

// Incremental elimination. Columns index only missing symbols, so decoding
// a single erasure in a large group only requires one row.
fn insert(rows: &mut [Option<Vec<u8>>], mut equation: Vec<u8>) -> bool {
    for (column, slot) in rows.iter_mut().enumerate() {
        let factor = equation[column];
        if factor == 0 {
            continue;
        }
        if let Some(pivot) = slot {
            accumulate(&mut equation, pivot, factor);
        } else {
            let scale = inv(factor);
            for x in &mut equation[column..] {
                *x = mul(*x, scale);
            }
            *slot = Some(equation);
            return true;
        }
    }
    false
}

fn solve(mut rows: Vec<Option<Vec<u8>>>) -> Option<Vec<Vec<u8>>> {
    let n = rows.len();
    for i in (0..n).rev() {
        let (left, right) = rows.split_at_mut(i);
        let pivot = right[0].as_ref()?;
        for slot in left {
            let row = slot.as_mut()?;
            let factor = row[i];
            accumulate(row, pivot, factor);
        }
    }
    rows.into_iter()
        .map(|row| {
            let row = row?;
            let size = u16::from_be_bytes([row[n], row[n + 1]]) as usize;
            let data = row.get(n + 2..n + 2 + size)?;
            row[n + 2 + size..]
                .iter()
                .all(|b| *b == 0)
                .then(|| data.to_vec())
        })
        .collect()
}

/// Return false without changing any sources if rank is insufficient or
/// symbol sizes are inconsistent. Rows may arrive in any order.
pub fn recover(sources: &mut [Option<Vec<u8>>], repairs: &[(u32, Vec<u8>)]) -> bool {
    let missing: Vec<_> = sources
        .iter()
        .enumerate()
        .filter_map(|(i, v)| v.is_none().then_some(i))
        .collect();
    let n = missing.len();
    if n == 0 {
        return true;
    }
    if n > repairs.len() {
        return false;
    }
    let size = repairs[0].1.len();
    if size < 2 || sources.iter().flatten().any(|p| p.len() > size - 2) {
        return false;
    }
    let mut rows = vec![None; n];
    let mut rank = 0;
    for (seed, coded) in repairs {
        if coded.len() != size {
            return false;
        }
        let coeff = coefficients(*seed, sources.len());
        let mut equation = Vec::with_capacity(n + size);
        equation.extend(missing.iter().map(|i| coeff[*i]));
        equation.extend_from_slice(coded);
        for (src, c) in sources.iter().zip(coeff) {
            if let Some(src) = src {
                apply_symbol(&mut equation[n..], src, c);
            }
        }
        rank += usize::from(insert(&mut rows, equation));
        if rank == n {
            break;
        }
    }
    if rank < n {
        return false;
    }
    let Some(data) = solve(rows) else {
        return false;
    };
    for (i, symbol) in missing.into_iter().zip(data) {
        sources[i] = Some(symbol);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_dependent_rows() {
        let originals = vec![vec![3], vec![4, 2], vec![8], vec![6, 7, 0, 5]];
        let mut sources = vec![None, Some(originals[1].clone()), None, None];
        let unchanged = sources.clone();
        let mut repairs = vec![(1, encode(&originals, 1)); 3];
        assert!(!recover(&mut sources, &repairs));
        assert_eq!(sources, unchanged);
        repairs.extend((2..=7).map(|seed| (seed, encode(&originals, seed))));
        assert!(recover(&mut sources, &repairs));
        assert_eq!(sources.into_iter().flatten().collect::<Vec<_>>(), originals);
    }
    #[test]
    fn field_arithmetic() {
        for i in 1..=255 {
            assert_eq!(mul(i, inv(i)), 1);
        }
        assert_eq!(mul(128, 2), 0x1d);
    }
}
