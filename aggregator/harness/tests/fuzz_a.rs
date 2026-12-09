//! Property (a): an attacker with neither the root key nor the session key can never move vault funds or change
//! vault/config/stage-of-others state, whatever the instruction tag, data or account list.
use harness::*;
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;

fn rand_route_like(rng: &mut Rng) -> Vec<u8> {
    let mut d = vec![8u8];
    d.extend_from_slice(&rng.interesting_u64().to_le_bytes());
    d.extend_from_slice(&rng.interesting_u64().to_le_bytes());
    let n = rng.below(5) as u8;
    d.push(n);
    for _ in 0..n {
        let kind = rng.below(4) as u8;
        d.push(kind);
        d.push([0u8, 1, 2, 9, 10, 11, 12, 17, 200][rng.below(9) as usize]);
        if kind == 2 {
            let len = rng.below(60) as u16;
            d.extend_from_slice(&len.to_le_bytes());
            let mut body = if rng.below(2) == 0 { JUP_ROUTE.to_vec() } else { rng.bytes(8) };
            body.extend(rng.bytes(len as usize));
            body.truncate(len as usize);
            d.extend(body);
        }
    }
    if rng.below(4) == 0 { d.extend(rng.rb(10)); }
    d
}

#[test]
fn attacker_fuzz() {
    let iters: u64 = std::env::var("ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(120_000);
    let seed: u64 = std::env::var("SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0xA11CE);
    let mut w = World::new(7);
    let mut rng = Rng(seed);
    let attacker = w.attacker.insecure_clone();
    let kp2 = Keypair::new();
    let stage0 = Keypair::new(); // attacker-created, zeroed, program-owned stage-size account
    let stage1 = Keypair::new(); // attacker-initialised stage for the victim vault
    let fake_prog = Address::new_unique();
    let (fake_vault_agg, fake_cfg_agg, fake_vault_own, fake_cfg_own) = (Address::new_unique(), Address::new_unique(), Address::new_unique(), Address::new_unique());
    let vault_acc = w.svm.get_account(&w.vault).unwrap();
    let cfg_acc = w.svm.get_account(&w.config).unwrap();
    put(&mut w.svm, fake_vault_agg, 10_000_000, vec![0; VAULT_BYTES], agg());
    put(&mut w.svm, fake_cfg_agg, 10_000_000, vec![0; CONFIG_BYTES], agg());
    // vault copy owned by attacker-controlled program with session = attacker
    let mut vd = vault_acc.data.clone();
    vd[81..113].copy_from_slice(attacker.pubkey().as_ref());
    put(&mut w.svm, fake_vault_own, 10_000_000, vd, fake_prog);
    let mut cd = cfg_acc.data.clone();
    cd[8..40].copy_from_slice(attacker.pubkey().as_ref());
    put(&mut w.svm, fake_cfg_own, 10_000_000, cd, fake_prog);
    for k in [&stage0, &stage1] {
        let lam = w.svm.minimum_balance_for_rent_exemption(STAGE_BYTES);
        put(&mut w.svm, k.pubkey(), lam, vec![0; STAGE_BYTES], agg());
    }
    // attacker initialises stage1 for the victim vault with an attacker-chosen action (legal: init_stage is unauthenticated)
    let init = Instruction { program_id: agg(), data: [vec![3u8], vec![9u8; 40]].concat(), accounts: vec![
        AccountMeta::new(attacker.pubkey(), true), AccountMeta::new(stage1.pubkey(), true), AccountMeta::new_readonly(w.vault, false)] };
    let r = send(&mut w.svm, &[init], &attacker, &[&stage1]);
    assert!(r.is_ok(), "{}", log_of(&r));
    // victim stage: created by admin (payer), partially uploaded
    let vstage = Keypair::new();
    let admin = w.admin.insecure_clone();
    let ixs = w.create_stage_ix(&admin, &vstage, &[1u8; 16]);
    assert!(send(&mut w.svm, &ixs, &admin, &[&vstage]).is_ok());
    let up = w.upload_ixs(&admin.pubkey(), &vstage.pubkey(), &vec![5u8; 3000]);
    assert!(send(&mut w.svm, &up[..2], &admin, &[]).is_ok());
    let pdata = Address::find_program_address(&[agg().as_ref()], &loader_up()).0;
    let fake_pdata = Address::new_unique();
    let mut pd = vec![0u8; 45]; pd[0] = 3; pd[12] = 1; pd[13..45].copy_from_slice(attacker.pubkey().as_ref());
    put(&mut w.svm, fake_pdata, 10_000_000, pd, loader_up());
    let att_mint = Address::new_unique();
    put(&mut w.svm, att_mint, 1_500_000, mint_acc(6), tokp());
    let att_fake_tok = Address::new_unique(); // attacker-created token account of the real mint, owner = vault (attacker wrote it by owning the mint? no: fabricated)
    put(&mut w.svm, att_fake_tok, 2_039_280, tok_acc(&w.m_in, &w.vault, 999), tokp());

    let mut pool: Vec<Address> = w.named().into_iter().map(|(_, k)| k).collect();
    pool.extend([kp2.pubkey(), stage0.pubkey(), stage1.pubkey(), vstage.pubkey(), fake_vault_agg, fake_cfg_agg, fake_vault_own, fake_cfg_own, pdata, fake_pdata, att_mint, att_fake_tok,
        Address::new_unique(), solana_sdk_ids::sysvar::clock::ID, solana_sdk_ids::sysvar::rent::ID, loader_up(), tokp()]);
    let signer_kps: Vec<&Keypair> = vec![&attacker, &kp2, &stage0, &stage1];
    // protected state: everything the attacker must not be able to alter
    let protected: Vec<Address> = vec![w.vault, w.config, w.t_in, w.t_out, w.t_x, w.t_in2, w.fee_to, w.session.pubkey(), w.treasury, w.admin.pubkey(),
        vstage.pubkey(), pdata, w.m_in, w.m_out, w.m_x, w.pin, w.pout, fake_vault_own, fake_cfg_own];
    let before = snap(&w.svm, &protected);
    let names = w.named();
    let nm = |a: &Address| names.iter().find(|(_, k)| k == a).map(|(n, _)| n.to_string()).unwrap_or_else(|| {
        if *a == stage0.pubkey() { "stage0".into() } else if *a == stage1.pubkey() { "stage1".into() } else if *a == vstage.pubkey() { "vstage".into() } else if *a == fake_vault_agg { "fake_vault_agg".into() } else if *a == fake_cfg_agg { "fake_cfg_agg".into() } else if *a == fake_vault_own { "fake_vault_own".into() } else if *a == fake_cfg_own { "fake_cfg_own".into() } else if *a == kp2.pubkey() { "kp2".into() } else { a.to_string() } });
    let mut stats = std::collections::BTreeMap::<String, u64>::new();
    let mut violations: Vec<String> = vec![];
    let (mut ok_cnt, mut panic_cnt) = (0u64, 0u64);
    let (vb, cb) = (w.svm.get_account(&w.vault).unwrap(), w.svm.get_account(&w.config).unwrap());
    let _ = (vb, cb);
    for it in 0..iters {
        // ---- data ----
        let tag = if rng.below(10) < 8 { rng.below(10) as u8 } else { rng.next() as u8 };
        let data: Vec<u8> = match (rng.below(3), tag) {
            (0, _) => { let mut d = rng.rb(200); if !d.is_empty() { d[0] = tag; } d }
            (_, 0) | (_, 1) => { let mut d = vec![tag]; if tag == 1 { d.extend_from_slice(attacker.pubkey().as_ref()); } d.extend_from_slice(attacker.pubkey().as_ref()); d.extend_from_slice(&rng.interesting_u64().to_le_bytes()[..4]); d.push(rng.below(3) as u8); d.push(rng.below(6) as u8); d.extend(rng.rb(130)); d }
            (_, 2) => { let mut d = vec![2u8]; if rng.below(2) == 0 { d.extend_from_slice(&w.root_pk); d.extend_from_slice(&w.net); } else { d.extend(rng.bytes(64)); } d }
            (_, 3) => { let mut d = vec![3u8]; d.extend(rng.rb(1100)); d }
            (_, 4) => { let mut d = vec![4u8]; let off: u32 = [0, 1, 7855, 7856, 7000, u32::MAX, u32::MAX - 3, 960][rng.below(8) as usize]; d.extend_from_slice(&off.to_le_bytes()); d.extend(rng.rb(1000)); d }
            (_, 5) => { let mut d = vec![5u8]; if rng.below(2) == 0 { d.push(rng.below(40) as u8); } d }
            (_, 8) => rand_route_like(&mut rng),
            _ => { let mut d = vec![tag]; d.extend(rng.rb(40)); d }
        };
        // ---- accounts ----
        let n = rng.below(16) as usize;
        let mut metas = vec![];
        let mut sign_kps: Vec<&Keypair> = vec![];
        for i in 0..n {
            // bias: first positions often the attacker (payer/admin slot)
            let key = if i == 0 && rng.below(2) == 0 { attacker.pubkey() } else { rng.pick(&pool) };
            let signer = signer_kps.iter().any(|k| k.pubkey() == key) && rng.below(3) != 0;
            let writable = rng.below(4) != 0 && key != tokp() && key != agg() && key != jup() && key != cpamm() && key != dlmm();
            if signer { if let Some(k) = signer_kps.iter().find(|k| k.pubkey() == key) { if key != attacker.pubkey() && !sign_kps.iter().any(|s| s.pubkey() == key) { sign_kps.push(k); } } }
            metas.push(if writable { AccountMeta { pubkey: key, is_signer: signer, is_writable: true } } else { AccountMeta { pubkey: key, is_signer: signer, is_writable: false } });
        }
        let ix = Instruction { program_id: agg(), accounts: metas.clone(), data: data.clone() };
        let r = send(&mut w.svm, &[ix], &attacker, &sign_kps);
        let logs = log_of(&r);
        if r.is_ok() { ok_cnt += 1; }
        if logs.contains("panicked") || logs.contains("ProgramFailedToComplete") { panic_cnt += 1; }
        let key = match &r { Ok(_) => format!("tag{tag} OK"), Err(e) => format!("tag{tag} {:?}", e.err) };
        *stats.entry(key.chars().take(80).collect()).or_default() += 1;
        let after = snap(&w.svm, &protected);
        if after != before {
            let mut diff = vec![];
            for (i, (a, b)) in before.iter().zip(&after).enumerate() { if a != b { diff.push(nm(&protected[i])); } }
            violations.push(format!("iter {it} seed {seed}: protected accounts changed {:?}\n  data={}\n  accounts={:?}\n  result={}", diff, hex(&data),
                metas.iter().map(|m| format!("{}{}{}", nm(&m.pubkey), if m.is_signer { "(s)" } else { "" }, if m.is_writable { "(w)" } else { "" })).collect::<Vec<_>>(), logs));
            restore(&mut w.svm, &protected, &before);
            if violations.len() > 5 { break; }
        }
        // Keep the attacker funded
        if it % 20000 == 0 { w.svm.airdrop(&attacker.pubkey(), 100_000_000_000).ok(); }
    }
    println!("PROPERTY a: {iters} random attacker transactions (tags 0-255, random data, random account lists incl. fake config/vault/stage/pdata owned by other programs)");
    println!("  tx succeeded: {ok_cnt}; SBF panics (tx aborted, no state change): {panic_cnt}; violations: {}", violations.len());
    for (k, v) in &stats { if k.contains("OK") { println!("  {k}: {v}"); } }
    for v in &violations { println!("VIOLATION {v}"); }
    assert!(violations.is_empty());
    let _ = Account::default();
}
