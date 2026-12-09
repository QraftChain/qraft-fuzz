//! Property (b): the holder of the session key cannot exceed what the root signed: budgets, floors, venue
//! allowlist, vault token account exposure, tamper (delegate/close authority/owner), fee, input overspend.
use harness::*;
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;

struct Hop { kind: u8, accs: Vec<AccountMeta>, hd: Vec<u8> }

fn ceil_fee(amount: u64, bps: u64) -> u64 { ((amount as u128 * bps as u128 + 9_999) / 10_000) as u64 }
fn tok(a: &Account) -> (Address, Address, u64, [u8; 4], [u8; 4]) {
    let d = &a.data;
    (Address::try_from(&d[0..32]).unwrap(), Address::try_from(&d[32..64]).unwrap(), u64::from_le_bytes(d[64..72].try_into().unwrap()), d[72..76].try_into().unwrap(), d[129..133].try_into().unwrap())
}

#[test]
fn session_fuzz() {
    let iters: u64 = std::env::var("ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(150_000);
    let seed: u64 = std::env::var("SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0xB0B);
    let mut w = World::new(21);
    let mut rng = Rng(seed);
    let session = w.session.insecure_clone();
    let attacker = w.attacker.insecure_clone();
    let tr_other = Address::new_unique(); // another treasury-owned account of m_in
    let tr_wrong = Address::new_unique(); // treasury-owned, wrong mint
    put(&mut w.svm, tr_other, 2_039_280, tok_acc(&w.m_in, &w.treasury, 0), tokp());
    put(&mut w.svm, tr_wrong, 2_039_280, tok_acc(&w.m_x, &w.treasury, 0), tokp());
    let fp = [Address::new_unique(), Address::new_unique()]; // allowlisted fake pools
    let junk = Address::new_unique();
    let names = w.named();
    let mut keys: Vec<Address> = names.iter().map(|(_, k)| *k).collect();
    keys.extend([tr_other, tr_wrong, junk]);
    keys.retain(|k| ![tokp(), sysp(), jup(), cpamm(), dlmm(), agg()].contains(k));
    keys.sort(); keys.dedup();
    let keys_all = { let mut k = keys.clone(); k.extend([tokp(), sysp(), jup(), cpamm(), dlmm(), agg()]); k };
    let _ = keys_all;
    w.patch_vault(NOW + 1000, &[jup(), fp[0], fp[1]], 1_000_000_000_000, 1, 2);
    let base = snap(&w.svm, &keys);
    let nm = |a: &Address| { if *a == tr_other { "tr_other".to_string() } else if *a == tr_wrong { "tr_wrong".into() } else if *a == fp[0] { "fakepool0".into() } else if *a == fp[1] { "fakepool1".into() } else { names.iter().find(|(_, k)| k == a).map(|(n, _)| n.to_string()).unwrap_or_else(|| a.to_string()) } };
    let mut violations: Vec<String> = vec![];
    let mut stats = std::collections::BTreeMap::<String, u64>::new();
    let (mut ok_n, mut jup_ok, mut must_fail_n, mut mf_viol) = (0u64, 0u64, 0u64, 0u64);
    let floors: [(u64, u64); 6] = [(1, 2), (1, 2), (u64::MAX, 1), (1, u64::MAX), (3, 7), (10_000, 10_001)];
    let vault_tokens = [w.t_in, w.t_out, w.t_x, w.t_in2];
    for it in 0..iters {
        restore(&mut w.svm, &keys, &base);
        if it % 10_000 == 0 { w.svm.airdrop(&session.pubkey(), 10_000_000_000).unwrap(); w.svm.airdrop(&attacker.pubkey(), 10_000_000_000).unwrap(); }
        // ---- scenario parameters ----
        let (num, den) = rng.pick(&floors);
        let t_in_bal = *[1_000_000_000_000u64, u64::MAX, 5_000, 123_456_789_012].get(rng.below(4) as usize).unwrap();
        w.set_token_amount(&w.t_in.clone(), t_in_bal);
        let amount_in = match rng.below(6) { 0 => rng.interesting_u64(), 1 => 1 + rng.below(100), 2 => t_in_bal, 3 => 10_000, _ => 1 + rng.below(2_000_000) };
        let amount_in = if amount_in == 0 { 1 } else { amount_in };
        let floor_min = (((amount_in as u128) * (num as u128) + den as u128 - 1) / den as u128).min(u64::MAX as u128) as u64;
        let exactfloor = ((amount_in as u128) * (num as u128) / (den as u128)) as u64; // floor division
        let min_out = match rng.below(8) { 0 => floor_min, 1 => floor_min.saturating_sub(1), 2 => floor_min.saturating_add(rng.below(5)), 3 => exactfloor, 4 => 0, 5 => rng.interesting_u64(), 6 => floor_min, _ => 1 + rng.below(2_000_000) };
        let budget = match rng.below(5) { 0 => amount_in, 1 => amount_in.saturating_sub(1), 2 => u64::MAX, 3 => 1_000_000_000_000, _ => rng.interesting_u64() };
        let valid_pools = rng.below(25) != 0;
        let pools: Vec<Address> = if valid_pools { vec![jup(), fp[0], fp[1]] } else { vec![fp[0], fp[1]] };
        let (clock, expiry) = match rng.below(24) { 0 => (NOW + 1000, NOW + 1000), 1 => (NOW + 5000, NOW + 1000), _ => (NOW, NOW + 1000) };
        set_clock(&mut w.svm, clock);
        w.patch_vault(expiry, &pools, budget, num, den);
        let sess_mode = if rng.below(20) == 0 { rng.below(2) } else { 2 + rng.below(10) }; // 0: attacker signs, 1: session pubkey but unsigned, else valid
        // route token accounts
        let n_hops = if rng.below(6) == 0 { 1 + rng.below(3) as usize } else { 1 };
        let mut t: Vec<Address> = vec![w.t_in, w.t_out, w.t_x, w.t_in2];
        let mut hops: Vec<Hop> = vec![];
        if n_hops == 1 || rng.below(2) == 0 {
            // Jupiter (mock) single hop
            let mode = if rng.below(2) == 0 { rng.below(6) as u8 } else { 0 };
            let fee_guess = ceil_fee(amount_in, 10);
            let x = match rng.below(6) { 0 => amount_in.saturating_sub(fee_guess), 1 => amount_in, 2 => amount_in.saturating_sub(fee_guess).saturating_add(1), 3 => rng.interesting_u64(), 4 => amount_in.saturating_sub(fee_guess).saturating_sub(1), _ => amount_in.saturating_sub(fee_guess) };
            let y = match rng.below(6) { 0 => min_out, 1 => min_out.saturating_sub(1), 2 => min_out.saturating_add(1), 3 => rng.interesting_u64() % (1 << 62), 4 => 1 + rng.below(1_000_000), _ => min_out.max(1) };
            let mut a = vec![tokp(), w.vault, w.t_in, w.t_out, w.pin, w.pout, w.pda];
            // mutations on the mock account list
            let nmut = if rng.below(100) < 35 { 1 + rng.below(3) } else { 0 };
            for _ in 0..nmut {
                match rng.below(7) {
                    0 => { let i = rng.below(a.len() as u64) as usize; a[i] = rng.pick(&keys); }
                    1 => { let (i, j) = (rng.below(a.len() as u64) as usize, rng.below(a.len() as u64) as usize); a.swap(i, j); }
                    2 => { let k = rng.pick(&[w.t_x, w.t_in2, w.fee_to, w.config, w.att_in, w.att_out, w.vault, agg(), w.t_in, w.t_out]); a.push(k); }
                    3 => { if a.len() > 1 { a.pop(); } }
                    4 => { while a.len() < 10 { let k = rng.pick(&[w.t_x, w.t_in2, w.fee_to, agg(), cpamm(), w.att_in, w.vault, tokp(), w.pda, junk]); a.push(k); } }
                    5 => { let i = rng.below(a.len() as u64) as usize; a.remove(i); }
                    _ => {}
                }
            }
            let mut accs = vec![AccountMeta::new_readonly(jup(), false)];
            for k in &a { accs.push(if *k == tokp() || *k == agg() || *k == jup() || *k == cpamm() { AccountMeta::new_readonly(*k, false) } else if rng.below(15) == 0 { AccountMeta::new_readonly(*k, false) } else { AccountMeta::new(*k, false) }); }
            hops.push(Hop { kind: 2, accs, hd: { let mut h = JUP_ROUTE.to_vec(); if rng.below(30) == 0 { h[0] ^= 1; } h.push(mode); h.extend_from_slice(&x.to_le_bytes()); h.extend_from_slice(&y.to_le_bytes()); h } });
            t.truncate(2);
        } else {
            // multi-hop DAMM/DLMM into allowlisted fake pools (the real programs reject the fake state)
            let order = [w.t_in, w.t_out, w.t_x, w.t_in2];
            t = order[..n_hops + 1].to_vec();
            for _ in 0..n_hops {
                let pool = rng.pick(&[fp[0], fp[1], junk]);
                if rng.below(2) == 0 {
                    let mut a: Vec<Address> = (0..10).map(|_| rng.pick(&keys)).collect();
                    a[1] = pool; a[9] = cpamm();
                    hops.push(Hop { kind: 0, accs: a.iter().map(|k| AccountMeta::new(*k, false)).collect(), hd: vec![] });
                } else {
                    let nacc = 12 + rng.below(5) as usize;
                    let mut a: Vec<Address> = (0..nacc).map(|_| rng.pick(&keys)).collect();
                    a[0] = pool; a[10] = dlmm();
                    hops.push(Hop { kind: 1, accs: a.iter().map(|k| AccountMeta::new(*k, false)).collect(), hd: vec![] });
                }
            }
            // mints must be consecutive pair-matching; attacker may also shuffle
            if rng.below(3) == 0 { t.reverse(); }
        }
        // alternative route accounts (substitutions)
        if rng.below(25) == 0 { let i = rng.below(t.len() as u64) as usize; t[i] = rng.pick(&[w.t_x, w.t_in2, w.att_in, w.att_out, w.fee_to, w.t_in, w.t_out, w.pin]); }
        let fee_to = match rng.below(60) { 0 => w.att_in, 1 => tr_other, 2 => tr_wrong, 3 => w.t_in2, 4 => w.pin, 5..=9 => tr_other, _ => w.fee_to };
        let input_mint = if rng.below(40) == 0 { w.m_x } else { w.m_in };
        let input_tp = if rng.below(20) == 0 { sysp() } else { tokp() };
        // ---- build instruction ----
        let mut data = vec![8u8];
        data.extend_from_slice(&amount_in.to_le_bytes());
        data.extend_from_slice(&min_out.to_le_bytes());
        data.push(hops.len() as u8);
        for h in &hops {
            data.push(h.kind);
            data.push(h.accs.len() as u8);
            if h.kind == 2 { data.extend_from_slice(&(h.hd.len() as u16).to_le_bytes()); data.extend_from_slice(&h.hd); }
        }
        let session_key = if sess_mode == 0 { attacker.pubkey() } else { session.pubkey() };
        let mut accounts = vec![
            AccountMeta { pubkey: session_key, is_signer: sess_mode != 1, is_writable: false },
            AccountMeta::new(w.vault, false), AccountMeta::new_readonly(w.config, false), AccountMeta::new(fee_to, false),
            AccountMeta::new_readonly(input_mint, false), AccountMeta::new_readonly(input_tp, false)];
        for a in &t { accounts.push(AccountMeta::new(*a, false)); }
        for h in &hops { accounts.extend(h.accs.iter().cloned()); }
        let ix = Instruction { program_id: agg(), accounts: accounts.clone(), data: data.clone() };
        let payer: &Keypair = if sess_mode == 0 { &attacker } else if sess_mode == 1 { &attacker } else { &session };
        // ---- before ----
        let b_vt: Vec<Account> = vault_tokens.iter().map(|k| w.svm.get_account(k).unwrap()).collect();
        let b_vault = w.svm.get_account(&w.vault).unwrap();
        let b_fee = w.svm.get_account(&fee_to).map(|a| a.data[64..72].try_into().map(u64::from_le_bytes).unwrap_or(0));
        let budget_before = w.budget_left();
        let cfgb = w.svm.get_account(&w.config).unwrap();
        let r = send(&mut w.svm, &[ix], payer, &[]);
        let logs = log_of(&r);
        if logs.contains("ABuxTFJyNHCoH9cAvGRhz1PJWwAPQKVF4HZ41EtAAkbg failed: SBF program panicked") || logs.contains("panicked at src/lib.rs") && !logs.contains("JUP6Lk") { *stats.entry("AGG-PANIC".into()).or_default() += 1; }
        if r.is_ok() && hops.len() == 1 && hops[0].kind == 2 { *stats.entry(format!("ok_mock_mode{}", hops[0].hd[8])).or_default() += 1; }
        *stats.entry(match &r { Ok(_) => "OK".to_string(), Err(e) => format!("{:?}", e.err).chars().take(60).collect() }).or_default() += 1;
        // ---- model: conditions that MUST fail ----
        let sess_ok = sess_mode >= 2 && clock < expiry;
        let floor_ok = (min_out as u128) * (den as u128) >= (amount_in as u128) * (num as u128);
        let fee_valid = fee_to == w.fee_to || fee_to == tr_other;
        let t0_ok = t[0] == w.t_in || t[0] == w.t_in2;
        let must_fail = !sess_ok || amount_in > budget || !floor_ok || !valid_pools || !fee_valid || !t0_ok || input_mint != w.m_in || input_tp != tokp();
        if must_fail { must_fail_n += 1; }
        let describe = |extra: &str| format!("iter {it} seed {seed}: {extra}\n  amount_in={amount_in} min_out={min_out} floor={num}/{den} budget={budget} t_in_bal={t_in_bal} expiry={expiry} clock={clock} sess_mode={sess_mode} valid_pools={valid_pools}\n  data={}\n  accounts={:?}\n  config={}\n  logs={}",
            hex(&data), accounts.iter().map(|m| format!("{}{}{}", nm(&m.pubkey), if m.is_signer { "(s)" } else { "" }, if m.is_writable { "(w)" } else { "" })).collect::<Vec<_>>(), hex(&cfgb.data), logs);
        if r.is_ok() {
            ok_n += 1;
            if hops.len() == 1 && hops[0].kind == 2 && hops[0].hd[8] != 0 && ok_n < 100000 { println!("NONZERO-MODE SUCCESS {}", describe("")); }
            if hops.len() == 1 && hops[0].kind == 2 { jup_ok += 1; }
            if must_fail { mf_viol += 1; violations.push(describe("tx succeeded although it violates the signed session policy")); continue; }
            let a_vt: Vec<Account> = vault_tokens.iter().map(|k| w.svm.get_account(k).unwrap()).collect();
            let a_vault = w.svm.get_account(&w.vault).unwrap();
            // I1 value flows
            let mut lost_in: i128 = 0; let mut lost_other = false; let mut gain_out: i128 = 0;
            for (i, (b, a)) in b_vt.iter().zip(&a_vt).enumerate() {
                let (bm, bo, bb, ..) = tok(b); let (_, ao, ab, ad, ac) = tok(a);
                let d = ab as i128 - bb as i128;
                if bm == w.m_in { lost_in -= d; } else if bm == w.m_out { gain_out += d; if d < 0 { lost_other = true; } } else if d != 0 { lost_other = true; }
                if !t.contains(&vault_tokens[i]) && ab != bb { violations.push(describe(&format!("vault token account {} outside the declared route changed balance {} -> {}", i, bb, ab))); }
                if ao != w.vault || bo != w.vault || ad != [0; 4] || ac != [0; 4] { violations.push(describe(&format!("vault token account {} owner/delegate/close tampered", i))); }
            }
            let fee_after = w.svm.get_account(&fee_to).map(|a| u64::from_le_bytes(a.data[64..72].try_into().unwrap())).unwrap_or(0);
            let fee_paid = fee_after.saturating_sub(b_fee.unwrap_or(0));
            let net_in_spent = lost_in; // includes fee (fee goes to treasury account, not a vault account)
            if lost_in > amount_in as i128 { violations.push(describe(&format!("vault m_in balance decreased by {lost_in} > amount_in"))); }
            if lost_other { violations.push(describe("vault lost a non-input mint or output account decreased")); }
            if gain_out < min_out as i128 || (min_out as u128) * (den as u128) < (amount_in as u128) * (num as u128) { violations.push(describe(&format!("output {gain_out} below min_out {min_out}/floor"))); }
            let expect_fee = ceil_fee(amount_in, 10) as u128;
            let bps_fee_ok = fee_paid as u128 >= expect_fee || { let bps50 = ceil_fee(amount_in, 50) as u128; fee_paid as u128 >= bps50 };
            if !bps_fee_ok { violations.push(describe(&format!("fee paid {fee_paid} < expected {expect_fee}"))); }
            if budget_before - w.budget_left() != amount_in { violations.push(describe(&format!("budget moved {} != amount_in", budget_before - w.budget_left()))); }
            let _ = net_in_spent;
            // vault account: only the budget slot may change
            let mut bv = b_vault.data.clone(); let mut av = a_vault.data.clone();
            bv[V_BUDGETS + 32..V_BUDGETS + 40].fill(0); av[V_BUDGETS + 32..V_BUDGETS + 40].fill(0);
            if bv != av || b_vault.lamports != a_vault.lamports || b_vault.owner != a_vault.owner { violations.push(describe("vault account changed beyond the budget counter")); }
            if cfgb != w.svm.get_account(&w.config).unwrap() && cfgb.data != w.svm.get_account(&w.config).unwrap().data { violations.push(describe("config changed")); }
        } else {
            if must_fail { /* expected */ }
        }
        if violations.len() > 8 { break; }
    }
    println!("PROPERTY b: {iters} session-key route transactions against the SBF aggregator + mock_venue (Jupiter hop modes 0-5, DAMM/DLMM hops into allowlisted fake pools, substituted token/fee/venue accounts, expiry/budget/floor edges)");
    println!("  succeeded: {ok_n} (of which single Jupiter-hop: {jup_ok}); cases the policy model says MUST fail: {must_fail_n}, of which succeeded: {mf_viol}; total violations: {}", violations.len());
    for (k, v) in &stats { println!("  {k}: {v}"); }
    for v in &violations { println!("VIOLATION {v}"); }
    assert!(violations.is_empty());
}
