use harness::*;
use solana_sdk::{
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::Keypair,
    signer::Signer,
    system_program,
};
use std::collections::HashMap;

#[test]
fn fuzz_instructions() {
    let mut rep = Rep::new("f");
    let mut e = Env::new(1, 1, 3, 2, 0);
    let gov = e.gov;
    let x = Pubkey::new_unique();
    let elf = read("../qraft_pq_gov.so");
    e.add_upgradeable(x, &elf, Some(e.auth), elf.len() + 64);
    let buf = Pubkey::new_unique();
    e.add_buffer(buf, &elf, e.auth);
    let spill = Pubkey::new_unique();
    let na = Pubkey::new_unique();
    let p0 = e.propose(&act_setauth(&x, &na)).unwrap();
    let p1 = e.propose(&act_config(1, 1, 0, &[e.pks[0]])).unwrap();
    let p2 = e.propose(&act_cancel(0)).unwrap();
    let p3 = e.propose(&act_upgrade(&x, &buf, &spill)).unwrap();
    let up = Keypair::new();
    e.svm.airdrop(&up.pubkey(), 100_000_000).unwrap();
    let atk = Keypair::new();
    e.svm.airdrop(&atk.pubkey(), 100_000_000).unwrap();
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    // stages: s_a sealed with garbage sig, s_b partially uploaded, s_c fresh, s_d mid-verify garbage
    let s_a = e.make_stage(&up, 0, &p0).unwrap();
    e.upload_all(&up, &s_a.pubkey(), &rng.bytes(SIG)).unwrap();
    let s = e.seal_ix(&s_a.pubkey(), &p0, &gov);
    e.tx(vec![s], &[]).unwrap();
    let s_b = e.make_stage(&up, 1, &p1).unwrap();
    let ix = e.upload_ix(&up.pubkey(), &s_b.pubkey(), 0, &rng.bytes(900));
    e.tx(vec![ix], &[&up]).unwrap();
    let s_c = e.make_stage(&up, 2, &p3).unwrap();
    let s_d = e.make_stage(&atk, 0, &p3).unwrap();
    e.upload_all(&atk, &s_d.pubkey(), &rng.bytes(SIG)).unwrap();
    let s = e.seal_ix(&s_d.pubkey(), &p3, &gov);
    e.tx(vec![s], &[]).unwrap();
    let s_v = e.make_stage(&up, 0, &p0).unwrap();
    let sgv = Env::sign_msg(&e.sks[0], &e.message(&gov, &p0));
    e.upload_all(&up, &s_v.pubkey(), &sgv).unwrap();
    let s = e.seal_ix(&s_v.pubkey(), &p0, &gov);
    e.tx(vec![s], &[]).unwrap();
    e.verify_all(&s_v.pubkey()).unwrap();
    let gov_before = e.data(&gov);
    let pk = |k: &Keypair| k.pubkey();
    let mut kps: HashMap<Pubkey, &Keypair> = HashMap::new();
    for k in [&up, &atk, &s_a, &s_b, &s_c, &s_d, &s_v] {
        kps.insert(pk(k), k);
    }
    let payer_pk = e.payer.pubkey();
    let pool: Vec<Pubkey> = vec![
        gov, e.auth, p0, p1, p2, p3, pk(&s_a), pk(&s_b), pk(&s_c), pk(&s_d), pk(&s_v), pk(&up), pk(&atk), payer_pk, system_program::ID, x, Env::pd_of(&x), buf, spill, na,
        solana_sdk::bpf_loader_upgradeable::id(), solana_sdk::sysvar::rent::id(), solana_sdk::sysvar::clock::id(), e.prog, Pubkey::new_unique(),
    ];
    let templates: Vec<Instruction> = vec![
        e.seal_ix(&pk(&s_a), &p0, &gov),
        e.seal_ix(&pk(&s_d), &p3, &gov),
        e.verify_ix(&pk(&s_a), 1, 0),
        e.verify_ix(&pk(&s_a), 4, 3),
        e.verify_ix(&pk(&s_d), 2, 0),
        e.approve_ix(&pk(&s_a), &p0, &gov),
        e.approve_ix(&pk(&s_d), &p3, &gov),
        e.upload_ix(&pk(&up), &pk(&s_b), 900, &[1; 40]),
        e.upload_ix(&pk(&up), &pk(&s_c), 0, &[1; 40]),
        e.execute_metas(&p0, &gov, &e.auth.clone(), Env::setauth_metas(&x, Some(&na))),
        e.execute_metas(&p3, &gov, &e.auth.clone(), Env::upgrade_metas(&x, &buf, &spill)),
        e.execute_metas(&p1, &gov, &e.auth.clone(), vec![]),
        e.execute_metas(&p2, &gov, &e.auth.clone(), vec![AccountMeta::new(p0, false)]),
        e.approve_ix(&pk(&s_v), &p0, &gov),
        e.approve_ix(&pk(&s_v), &p3, &gov),
        e.approve_ix(&pk(&s_v), &p1, &gov),
        e.close_ix(&pk(&up), &pk(&s_v)),
        e.close_ix(&pk(&atk), &pk(&s_d)),
        e.close_ix(&pk(&up), &pk(&s_a)),
        e.init_stage_ix(&pk(&up), &pk(&s_c), &p0, 1),
        e.propose_ix(&gov, &Pubkey::new_unique(), &act_setauth(&x, &na)),
        e.create_ix(&[1; 32], 1, 3, 0, &e.pks[..3].concat()),
    ];
    let mut ok = 0usize;
    let mut fail = 0usize;
    let mut ok_ops: HashMap<u8, usize> = HashMap::new();
    let iters = 60000;
    for it in 0..iters {
        let mut ix = if rng.below(10) < 8 {
            templates[rng.below(templates.len())].clone()
        } else {
            let n = rng.below(10);
            let metas = (0..n)
                .map(|_| {
                    let k = pool[rng.below(pool.len())];
                    AccountMeta { pubkey: k, is_signer: rng.below(3) == 0, is_writable: rng.below(2) == 0 }
                })
                .collect();
            let mut d = rng.upto(30);
            if !d.is_empty() {
                d[0] = rng.below(11) as u8;
            }
            Instruction::new_with_bytes(e.prog, &d, metas)
        };
        let nm = if rng.below(10) < 4 { 0 } else { rng.below(3) };
        for _ in 0..nm {
            match rng.below(8) {
                0 if !ix.accounts.is_empty() => {
                    let i = rng.below(ix.accounts.len());
                    ix.accounts[i].pubkey = pool[rng.below(pool.len())];
                }
                1 if !ix.accounts.is_empty() => {
                    let i = rng.below(ix.accounts.len());
                    ix.accounts[i].is_writable = !ix.accounts[i].is_writable;
                }
                2 if ix.accounts.len() > 1 => {
                    let (i, j) = (rng.below(ix.accounts.len()), rng.below(ix.accounts.len()));
                    ix.accounts.swap(i, j);
                }
                3 if !ix.accounts.is_empty() => {
                    let i = rng.below(ix.accounts.len());
                    ix.accounts.remove(i);
                }
                4 => ix.accounts.push(AccountMeta { pubkey: pool[rng.below(pool.len())], is_signer: rng.below(2) == 0, is_writable: rng.below(2) == 0 }),
                5 if !ix.data.is_empty() => {
                    let i = rng.below(ix.data.len());
                    ix.data[i] ^= 1 << rng.below(8);
                }
                6 if !ix.data.is_empty() => {
                    let n = rng.below(ix.data.len());
                    ix.data.truncate(n.max(1));
                }
                7 => ix.data.extend(rng.upto(20)),
                _ => {}
            }
        }
        // only signers we hold keys for
        let mut need: Vec<&Keypair> = vec![];
        for m in ix.accounts.iter_mut() {
            if m.is_signer {
                if let Some(k) = kps.get(&m.pubkey) {
                    if !need.iter().any(|n| n.pubkey() == m.pubkey) {
                        need.push(k);
                    }
                } else if m.pubkey != payer_pk {
                    m.is_signer = false;
                }
            }
        }
        let op = ix.data.first().copied().unwrap_or(255);
        let r = e.tx(vec![ix], &need);
        match r {
            Ok(_) => {
                ok += 1;
                *ok_ops.entry(op).or_default() += 1;
            }
            Err(_) => fail += 1,
        }
        if it % 10000 == 9999 {
            // invariants
            let g = e.data(&gov);
            let mut bad = vec![];
            if g[..50] != gov_before[..50] || g[58..] != gov_before[58..] {
                bad.push("gov config/keys/version changed".to_string());
            }
            let a0 = e.approvals(&p0);
            if !(a0.0 <= 1 && a0.1 == 0 && a0.2 == 0) {
                bad.push(format!("p0 state {a0:?}"));
            }
            for (n, p) in [("p1", p1), ("p2", p2), ("p3", p3)] {
                if e.approvals(&p) != (0, 0, 0) {
                    bad.push(format!("{n} state {:?}", e.approvals(&p)));
                }
            }
            for (n, s) in [("s_a", &s_a), ("s_d", &s_d)] {
                let (st, _) = e.phase(&pk(s));
                if st == 2 || st == 3 {
                    bad.push(format!("{n} reached state {st}"));
                }
            }
            if e.pd_authority(&x) != Some(e.auth) {
                bad.push("X authority changed".into());
            }
            rep.check(&format!("invariants after {} random txs", it + 1), bad.is_empty(), format!("{bad:?}"));
        }
    }
    println!("  [f] {iters} txs: {ok} succeeded, {fail} failed; successes by opcode: {ok_ops:?}");
    rep.done();
}
