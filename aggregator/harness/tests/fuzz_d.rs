//! Property (d): arithmetic edge cases. Exact oracle for honest-venue routes: fee rounding (ceil, 10/50/100/0 bps),
//! u64::MAX amounts, floor with huge num/den (u128 products), zero amounts, exact budget accounting.
use harness::*;
use solana_instruction::{AccountMeta, Instruction};
use solana_signer::Signer;

fn ceil_fee(a: u64, bps: u64) -> u64 { ((a as u128 * bps as u128 + 9_999) / 10_000) as u64 }

#[test]
fn arithmetic_fuzz() {
    let iters: u64 = std::env::var("ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(150_000);
    let seed: u64 = std::env::var("SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0xD00D);
    let mut w = World::new(44);
    let mut rng = Rng(seed);
    let admin = w.admin.insecure_clone();
    let session = w.session.insecure_clone();
    // ---- config update path (admin only): fee ceilings ----
    let upd = |w: &mut World, signer_ok: bool, fm: u16, fo: u16, majors: &[Address]| -> bool {
        let who = if signer_ok { w.admin.insecure_clone() } else { w.attacker.insecure_clone() };
        let mut d = vec![1u8]; d.extend_from_slice(who.pubkey().as_ref()); d.extend_from_slice(w.treasury.as_ref());
        d.extend_from_slice(&fm.to_le_bytes()); d.extend_from_slice(&fo.to_le_bytes()); d.push(0); d.push(majors.len() as u8);
        for m in majors { d.extend_from_slice(m.as_ref()); }
        let ix = Instruction { program_id: agg(), data: d, accounts: vec![AccountMeta::new_readonly(who.pubkey(), true), AccountMeta::new(w.config, false)] };
        send(&mut w.svm, &[ix], &who, &[]).is_ok()
    };
    let mut cfg_cases = 0u64; let mut viol: Vec<String> = vec![];
    for (fm, fo, want) in [(100u16, 100u16, true), (101, 0, false), (0, 101, false), (u16::MAX, u16::MAX, false), (0, 0, true), (1, 100, true)] {
        cfg_cases += 1;
        let mm = [w.m_in, w.m_out];
        if upd(&mut w, true, fm, fo, &mm) != want { viol.push(format!("update_config fees {fm}/{fo}: expected ok={want}")); }
    }
    cfg_cases += 1; if upd(&mut w, false, 1, 1, &[]) { viol.push("update_config by non-admin succeeded".into()); }
    let _ = (&admin, &session);
    let vkeys = vec![w.vault, w.t_in, w.t_out, w.t_x, w.t_in2, w.fee_to, w.pin, w.pout, w.config];
    let mut stats = std::collections::BTreeMap::<String, u64>::new();
    let (mut agree_ok, mut agree_fail) = (0u64, 0u64);
    let fee_cfgs: [(u16, u16, Vec<usize>); 6] = [(10, 50, vec![0, 1]), (10, 50, vec![0]), (100, 100, vec![0, 1]), (0, 0, vec![0, 1]), (0, 100, vec![]), (7, 99, vec![0, 1])];
    for it in 0..iters {
        if it % 10_000 == 0 { w.svm.airdrop(&session.pubkey(), 10_000_000_000).unwrap(); }
        let (fm, fo, majors) = fee_cfgs[rng.below(6) as usize].clone();
        let ms: Vec<Address> = majors.iter().map(|i| [w.m_in, w.m_out][*i]).collect();
        let is_major = majors.len() == 2;
        // set config directly via the real update_config instruction (admin)
        if !upd(&mut w, true, fm, fo, &ms) { viol.push(format!("could not set config {fm}/{fo}")); break; }
        let bps = if is_major { fm } else { fo } as u64;
        let snapshot_base = snap(&w.svm, &vkeys);
        let (num, den) = match rng.below(8) { 0 => (u64::MAX, 1), 1 => (1, u64::MAX), 2 => (u64::MAX, u64::MAX), 3 => (1, 1), 4 => (3, 7), 5 => (u64::MAX, u64::MAX - 1), 6 => (1 + rng.below(10), 1 + rng.below(10)), _ => (rng.interesting_u64().max(1), rng.interesting_u64().max(1)) };
        let t_in_bal = match rng.below(4) { 0 => u64::MAX, 1 => u64::MAX - 1, 2 => 1 << 63, _ => 1_000_000_000_000 };
        w.set_token_amount(&w.t_in.clone(), t_in_bal);
        let amount_in = match rng.below(9) { 0 => u64::MAX, 1 => u64::MAX - rng.below(5), 2 => 1, 3 => 0, 4 => 9_999 + rng.below(3), 5 => 10_000 * (1 + rng.below(5)), 6 => t_in_bal, 7 => rng.below(100), _ => rng.interesting_u64() };
        let budget = match rng.below(4) { 0 => amount_in, 1 => amount_in.wrapping_sub(1), 2 => u64::MAX, _ => rng.interesting_u64() };
        w.patch_vault(NOW + 1000, &[jup()], budget, num, den);
        let fee = ceil_fee(amount_in, bps);
        let net = amount_in.saturating_sub(fee);
        let floor_min = (((amount_in as u128) * (num as u128) + den as u128 - 1) / den as u128).min(u128::MAX);
        let min_out: u64 = match rng.below(7) { 0 => floor_min.min(u64::MAX as u128) as u64, 1 => (floor_min.saturating_sub(1)).min(u64::MAX as u128) as u64, 2 => floor_min.saturating_add(1).min(u64::MAX as u128) as u64, 3 => 0, 4 => 1, 5 => u64::MAX, _ => rng.interesting_u64() };
        let x = match rng.below(6) { 0 => net.saturating_add(1), 1 => net.saturating_sub(1), 2 => 0, 3 => rng.interesting_u64(), _ => net };
        let y = match rng.below(6) { 0 => min_out.min(1 << 62), 1 => min_out.saturating_sub(1).min(1 << 62), 2 => 0, 3 => (1u64 << 62), 4 => rng.below(1 << 62), _ => min_out.min(1 << 62).max(1) };
        let accs = vec![AccountMeta::new_readonly(tokp(), false), AccountMeta::new(w.vault, false), AccountMeta::new(w.t_in, false), AccountMeta::new(w.t_out, false), AccountMeta::new(w.pin, false), AccountMeta::new(w.pout, false), AccountMeta::new_readonly(w.pda, false)];
        let ix = w.route_ix(&session.pubkey(), amount_in, min_out, &accs, &hd(0, x, y));
        let (b_in, b_out, b_fee, b_pin, b_pout) = (tok_amount(&w.svm, &w.t_in), tok_amount(&w.svm, &w.t_out), tok_amount(&w.svm, &w.fee_to), tok_amount(&w.svm, &w.pin), tok_amount(&w.svm, &w.pout));
        let r = send(&mut w.svm, &[ix], &session, &[]);
        // ---- oracle ----
        let floor_ok = (min_out as u128) * (den as u128) >= (amount_in as u128) * (num as u128);
        let model_ok = amount_in != 0 && amount_in <= budget && floor_ok && fee <= t_in_bal && x <= t_in_bal - fee && x <= net && y != 0 && y >= min_out && y <= b_pout
            && (b_pin as u128 + x as u128) <= u64::MAX as u128;
        let got_ok = r.is_ok();
        *stats.entry(if got_ok { "OK".into() } else { custom_err(&r).map(|c| format!("Custom({c})")).unwrap_or_else(|| format!("{:?}", r.as_ref().err().unwrap().err).chars().take(50).collect()) }).or_default() += 1;
        let ctx = || format!("iter {it} seed {seed}: amount_in={amount_in} min_out={min_out} floor={num}/{den} budget={budget} t_in_bal={t_in_bal} fees={fm}/{fo} major={is_major} x={x} y={y}\n  route data={}\n  logs={}", hex(&ix_data_dummy(amount_in, min_out, x, y)), log_of(&r));
        if got_ok != model_ok {
            viol.push(format!("oracle mismatch: program ok={got_ok}, model ok={model_ok}\n  {}", ctx()));
        } else if got_ok {
            agree_ok += 1;
            let (a_in, a_out, a_fee) = (tok_amount(&w.svm, &w.t_in), tok_amount(&w.svm, &w.t_out), tok_amount(&w.svm, &w.fee_to));
            if b_in - a_in != fee + x { viol.push(format!("vault input debit {} != fee {} + x {}\n  {}", b_in - a_in, fee, x, ctx())); }
            if a_fee - b_fee != fee { viol.push(format!("fee_to credit {} != ceil fee {}\n  {}", a_fee - b_fee, fee, ctx())); }
            if a_out - b_out != y { viol.push(format!("vault output credit {} != y {}\n  {}", a_out - b_out, y, ctx())); }
            if w.budget_left() != budget - amount_in { viol.push(format!("budget accounting off\n  {}", ctx())); }
        } else { agree_fail += 1; }
        restore(&mut w.svm, &vkeys, &snapshot_base);
        if viol.len() > 6 { break; }
    }
    println!("PROPERTY d: {iters} exact-oracle arithmetic routes (+{cfg_cases} update_config fee-cap cases); program/oracle agree on success {agree_ok} and failure {agree_fail}; violations {}", viol.len());
    for (k, v) in &stats { println!("  {k}: {v}"); }
    for v in &viol { println!("VIOLATION {v}"); }
    assert!(viol.is_empty());
}
fn ix_data_dummy(a: u64, m: u64, x: u64, y: u64) -> Vec<u8> { let mut d = vec![]; for v in [a, m, x, y] { d.extend_from_slice(&v.to_le_bytes()); } d }
