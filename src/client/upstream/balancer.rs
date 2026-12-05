use crate::client::config::BalanceStrategy;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Stateless/lightweight upstream selection planner supporting
/// `Failover`, `RoundRobin`, `LeastConn`, and `Weighted`.
#[derive(Debug, Default)]
pub struct Balancer {
    rr_cursor: AtomicUsize,
}

#[derive(Debug, Clone, Copy)]
pub struct CandidateMeta {
    pub index: usize,
    pub weight: u32,
    pub active_conns: usize,
    pub healthy: bool,
}

impl Balancer {
    /// Returns an ordered list of upstream indices to attempt (healthy candidates first,
    /// followed by unhealthy candidates as last-resort half-open probes).
    pub fn ordered_candidates(
        &self,
        strategy: BalanceStrategy,
        items: &[CandidateMeta],
    ) -> Vec<usize> {
        let mut healthy: Vec<CandidateMeta> = items.iter().copied().filter(|c| c.healthy).collect();
        let unhealthy: Vec<CandidateMeta> = items.iter().copied().filter(|c| !c.healthy).collect();

        let mut order = Vec::with_capacity(items.len());
        if !healthy.is_empty() {
            match strategy {
                BalanceStrategy::Failover => {
                    // Preserve configured priority order.
                    order.extend(healthy.iter().map(|c| c.index));
                }
                BalanceStrategy::RoundRobin => {
                    let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % healthy.len();
                    for i in 0..healthy.len() {
                        order.push(healthy[(start + i) % healthy.len()].index);
                    }
                }
                BalanceStrategy::LeastConn => {
                    healthy.sort_by_key(|c| (c.active_conns, c.index));
                    order.extend(healthy.iter().map(|c| c.index));
                }
                BalanceStrategy::Weighted => {
                    // Deterministic weighted selection by expanding cursor modulo total weight.
                    let total_weight: usize =
                        healthy.iter().map(|c| (c.weight.max(1)) as usize).sum();
                    let pick = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % total_weight;
                    let mut acc = 0usize;
                    let mut primary_pos = 0usize;
                    for (pos, c) in healthy.iter().enumerate() {
                        acc += c.weight.max(1) as usize;
                        if pick < acc {
                            primary_pos = pos;
                            break;
                        }
                    }
                    for i in 0..healthy.len() {
                        order.push(healthy[(primary_pos + i) % healthy.len()].index);
                    }
                }
            }
        }

        // Append unhealthy entries at the end so if all upstreams are circuit-open,
        // we can still probe and recover without deadlocking.
        order.extend(unhealthy.iter().map(|c| c.index));
        order
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_robin_and_least_conn_skip_unhealthy_first() {
        let b = Balancer::default();
        let items = vec![
            CandidateMeta {
                index: 0,
                weight: 1,
                active_conns: 10,
                healthy: true,
            },
            CandidateMeta {
                index: 1,
                weight: 1,
                active_conns: 0,
                healthy: false,
            },
            CandidateMeta {
                index: 2,
                weight: 1,
                active_conns: 2,
                healthy: true,
            },
        ];

        let lc = b.ordered_candidates(BalanceStrategy::LeastConn, &items);
        assert_eq!(lc, vec![2, 0, 1]);

        let rr1 = b.ordered_candidates(BalanceStrategy::RoundRobin, &items);
        let rr2 = b.ordered_candidates(BalanceStrategy::RoundRobin, &items);
        assert_ne!(rr1[0], rr2[0]);
        assert_eq!(rr1[2], 1);
    }

    #[test]
    fn weighted_respects_weights() {
        let b = Balancer::default();
        let items = vec![
            CandidateMeta {
                index: 0,
                weight: 3,
                active_conns: 0,
                healthy: true,
            },
            CandidateMeta {
                index: 1,
                weight: 1,
                active_conns: 0,
                healthy: true,
            },
        ];
        let mut counts = [0usize; 2];
        for _ in 0..40 {
            let order = b.ordered_candidates(BalanceStrategy::Weighted, &items);
            counts[order[0]] += 1;
        }
        assert_eq!(counts[0], 30);
        assert_eq!(counts[1], 10);
    }
}
