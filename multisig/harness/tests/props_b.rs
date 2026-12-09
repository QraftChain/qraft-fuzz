use harness::*;
use solana_sdk::{pubkey::Pubkey, signature::Keypair, signer::Signer};

const DAY30: u64 = 30 * 86_400;

fn fx(e: &mut Env) -> (Pubkey, Pubkey, Pubkey, Pubkey) {
    // program X (authority = gov auth), buffer, spill, new authority
    let x = Pubkey::new_unique();
    let elf = read("../qraft_pq_gov.so");
    e.add_upgradeable(x, &elf, Some(e.auth), elf.len() + 64);
    (x, Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique())
}

#[test]
fn prop_b_timelock() {
    let mut rep = Rep::new("b");
    let mut e = Env::new(1, 1, 3, 2, 1000);
    let (x, _b, _s, na) = fx(&mut e);
    let sa = || Env::setauth_metas(&x, Some(&na));
    let p = e.propose(&act_setauth(&x, &na)).unwrap();
    e.approve_full(&p, 0).unwrap();
    e.set_time(T0 + 50);
    e.approve_full(&p, 1).unwrap();
    let (_, _, ready) = e.approvals(&p);
    rep.check("ready_at = last approval time + current timelock", ready == T0 + 50 + 1000, format!("{ready}"));
    e.set_time(T0 + 500);
    e.approve_full(&p, 2).unwrap();
    rep.check("third approval does not move ready_at", e.approvals(&p).2 == ready, format!("{:?}", e.approvals(&p)));
    for dt in [0, 1, 999, 1049] {
        e.set_time(T0 + dt);
        let r = e.execute_simple(&p, sa());
        if (T0 + dt) < ready {
            rep.reject(&format!("execute at ready-{}", ready - T0 - dt), r);
        }
    }
    e.set_time(ready - 1);
    rep.reject("execute at ready_at-1", e.execute_simple(&p, sa()));
    e.set_time(ready);
    rep.accept("execute at ready_at", e.execute_simple(&p, sa()));
    rep.check("authority changed to na", e.pd_authority(&x) == Some(na), format!("{:?}", e.pd_authority(&x)));
    rep.reject("execute replay", e.execute_simple(&p, sa()));

    // cancel has no delay
    let q = e.propose(&act_setauth(&x, &na)).unwrap();
    let qid = e.next_id(&e.gov.clone()) - 1;
    let c = e.propose(&act_cancel(qid)).unwrap();
    e.approve_full(&c, 0).unwrap();
    e.approve_full(&c, 1).unwrap();
    rep.check("cancel ready_at == now (no delay)", e.approvals(&c).2 == e.now(), format!("{:?} now {}", e.approvals(&c), e.now()));
    // wrong target
    let other = e.propose(&act_setauth(&x, &na)).unwrap();
    let ix = e.execute_metas(&c, &e.gov.clone(), &e.auth.clone(), vec![solana_sdk::instruction::AccountMeta::new(other, false)]);
    rep.reject("cancel with wrong target prop", e.tx(vec![ix], &[]));
    let ix = e.execute_metas(&c, &e.gov.clone(), &e.auth.clone(), vec![solana_sdk::instruction::AccountMeta::new(c, false)]);
    rep.reject("cancel targeting itself", e.tx(vec![ix], &[]));
    rep.reject("cancel without target account", e.execute_simple(&c, vec![]));
    let ix = e.execute_metas(&c, &e.gov.clone(), &e.auth.clone(), vec![solana_sdk::instruction::AccountMeta::new(q, false)]);
    rep.accept("cancel executes immediately", e.tx(vec![ix], &[]));
    rep.check("target cancelled (status 2)", e.approvals(&q).1 == 2, format!("{:?}", e.approvals(&q)));
    rep.reject("approve cancelled proposal", e.approve_full(&q, 0));
    rep.reject("execute cancelled proposal", e.execute_simple(&q, sa()));
    // cancel an executed proposal
    let c2 = e.propose(&act_cancel(0)).unwrap();
    e.approve_full(&c2, 0).unwrap();
    e.approve_full(&c2, 1).unwrap();
    let ix = e.execute_metas(&c2, &e.gov.clone(), &e.auth.clone(), vec![solana_sdk::instruction::AccountMeta::new(p, false)]);
    rep.reject("cancel already-executed proposal", e.tx(vec![ix], &[]));

    // mid-way config change: lower the timelock to 0 while proposal U is pending
    let u = e.propose(&act_setauth(&x, &Pubkey::new_unique())).unwrap();
    let t_u = e.now();
    e.approve_full(&u, 0).unwrap();
    e.approve_full(&u, 1).unwrap();
    let ready_u = e.approvals(&u).2;
    rep.check("U ready_at = now+1000", ready_u == t_u + 1000, format!("{ready_u}"));
    let keys = [e.pks[0], e.pks[1], e.pks[2]];
    let s = e.propose(&act_config(2, 3, 0, &keys)).unwrap();
    e.approve_full(&s, 0).unwrap();
    e.approve_full(&s, 1).unwrap();
    let (_, _, ready_s) = e.approvals(&s);
    rep.check("config-change proposal itself is delayed by OLD timelock", ready_s == e.now() + 1000, format!("{ready_s}"));
    rep.reject("execute SetConfig(timelock 0) before old timelock elapsed", e.execute_simple(&s, vec![]));
    e.set_time(ready_s.max(ready_u));
    let na2 = match e.data(&u)[68] { 1 => Pubkey::new_from_array(e.data(&u)[101..133].try_into().unwrap()), _ => na };
    let _ = na2;
    rep.accept("execute SetConfig (timelock->0) after delay", e.execute_simple(&s, vec![]));
    rep.reject("U (approved under timelock 1000) executes after config change", e.execute_simple(&u, Env::setauth_metas(&x, Some(&Pubkey::new_from_array(e.data(&u)[101..133].try_into().unwrap())))));
    // new proposal under timelock 0
    let v = e.propose(&act_setauth(&x, &na)).unwrap();
    e.approve_full(&v, 0).unwrap();
    e.approve_full(&v, 1).unwrap();
    rep.check("post-change proposal ready_at = now", e.approvals(&v).2 == e.now(), format!("{:?}", e.approvals(&v)));
    // raising the timelock again: approvals made before the raise are voided; new ones use the new delay
    let w = e.propose(&act_setauth(&x, &na)).unwrap();
    e.approve_full(&w, 0).unwrap();
    let s2 = e.propose(&act_config(2, 3, DAY30, &keys)).unwrap();
    e.approve_full(&s2, 0).unwrap();
    e.approve_full(&s2, 1).unwrap();
    rep.accept("execute SetConfig(30d)", e.execute_simple(&s2, vec![]));
    rep.reject("approve W (version voided) after config change", e.approve_full(&w, 1));
    let (x2, _, _, _) = fx(&mut e);
    let z = e.propose(&act_setauth(&x2, &na)).unwrap();
    e.approve_full(&z, 0).unwrap();
    e.approve_full(&z, 1).unwrap();
    rep.check("ready_at uses new 30d timelock", e.approvals(&z).2 == e.now() + DAY30 as i64, format!("{:?}", e.approvals(&z)));
    e.set_time(e.now() + DAY30 as i64 - 1);
    rep.reject("execute 1s before 30d", e.execute_simple(&z, Env::setauth_metas(&x2, Some(&na))));
    e.set_time(e.now() + 1);
    rep.accept("execute at 30d", e.execute_simple(&z, Env::setauth_metas(&x2, Some(&na))));
    // bound check: timelock 30d accepted, 30d+1 and u64::MAX, i64::MAX rejected at propose
    for tl in [DAY30 + 1, u64::MAX, i64::MAX as u64, 1u64 << 63] {
        rep.reject(&format!("propose SetConfig timelock {tl}"), e.propose(&act_config(2, 3, tl, &keys)).map(|_| Default::default()));
    }
    let _ = Keypair::new().pubkey();
    rep.done();
}

#[test]
fn prop_c_version_void() {
    let mut rep = Rep::new("c");
    let mut e = Env::new(1, 1, 3, 2, 0);
    let (x, _b, _s, na) = fx(&mut e);
    let sa = || Env::setauth_metas(&x, Some(&na));
    let gov = e.gov;
    let p1 = e.propose(&act_setauth(&x, &na)).unwrap(); // partial: 1 approval + verified unconsumed stage
    let p2 = e.propose(&act_setauth(&x, &na)).unwrap(); // fully approved, ready
    let p3 = e.propose(&act_setauth(&x, &na)).unwrap(); // sealed-not-verified stage
    let sc = e.propose(&act_config(1, 2, 0, &[e.pks[3], e.pks[4]])).unwrap(); // rotate to keys 3,4
    let sc2 = e.propose(&act_config(1, 3, 0, &[e.pks[0], e.pks[1], e.pks[2]])).unwrap(); // second config, concurrently ready
    e.approve_full(&p1, 0).unwrap();
    e.approve_full(&p2, 0).unwrap();
    e.approve_full(&p2, 1).unwrap();
    // a verified-but-not-recorded stage for p1/signer 1
    let up = Keypair::new();
    e.svm.airdrop(&up.pubkey(), 10_000_000).unwrap();
    let st_v = e.make_stage(&up, 1, &p1).unwrap();
    let sg = Env::sign_msg(&e.sks[1], &e.message(&gov, &p1));
    e.upload_all(&up, &st_v.pubkey(), &sg).unwrap();
    let s = e.seal_ix(&st_v.pubkey(), &p1, &gov);
    e.tx(vec![s], &[]).unwrap();
    e.verify_all(&st_v.pubkey()).unwrap();
    // sealed-not-verified for p3/signer 1
    let st_s = e.make_stage(&up, 1, &p3).unwrap();
    let sg3 = Env::sign_msg(&e.sks[1], &e.message(&gov, &p3));
    e.upload_all(&up, &st_s.pubkey(), &sg3).unwrap();
    // uploaded but not sealed for p3/signer 2
    let st_u = e.make_stage(&up, 2, &p3).unwrap();
    let sg32 = Env::sign_msg(&e.sks[2], &e.message(&gov, &p3));
    e.upload_all(&up, &st_u.pubkey(), &sg32).unwrap();
    let s = e.seal_ix(&st_s.pubkey(), &p3, &gov);
    e.tx(vec![s], &[]).unwrap();
    // both config proposals approved (tl 0 => ready now)
    e.approve_full(&sc, 0).unwrap();
    e.approve_full(&sc, 1).unwrap();
    e.approve_full(&sc2, 0).unwrap();
    e.approve_full(&sc2, 1).unwrap();
    rep.check("p2, sc, sc2 all ready", e.approvals(&p2).2 != 0 && e.approvals(&sc).2 != 0 && e.approvals(&sc2).2 != 0, "".into());
    rep.accept("execute rotation SetConfig (keys 3,4, thr1)", e.execute_simple(&sc, vec![]));
    rep.check("config version bumped to 1", u64::from_le_bytes(e.data(&gov)[58..66].try_into().unwrap()) == 1, "".into());
    rep.reject("execute p2 (was fully approved & ready) after version bump", e.execute_simple(&p2, sa()));
    rep.reject("execute concurrently-ready second SetConfig after bump", e.execute_simple(&sc2, vec![]));
    rep.reject("re-execute rotation proposal", e.execute_simple(&sc, vec![]));
    let ap = e.approve_ix(&st_v.pubkey(), &p1, &gov);
    rep.reject("record verified stage for p1 after bump", e.tx(vec![ap], &[]));
    // finish verifying p3 sealed stage then approve
    let r = e.verify_all(&st_s.pubkey());
    let _ = r;
    let ap = e.approve_ix(&st_s.pubkey(), &p3, &gov);
    rep.reject("record sealed-then-verified stage for p3 after bump", e.tx(vec![ap], &[]));
    let s = e.seal_ix(&st_u.pubkey(), &p3, &gov);
    rep.reject("seal stage for old-version proposal after bump", e.tx(vec![s], &[]));
    rep.reject("fresh full approval flow on old proposal p1 (old key idx0 / 1)", e.approve_full(&p1, 1));
    rep.check("p1 approvals unchanged (1)", e.approvals(&p1).0 == 1, format!("{:?}", e.approvals(&p1)));
    // old keys cannot approve new proposals
    let n1 = e.propose(&act_setauth(&x, &na)).unwrap();
    rep.reject("old key0 as idx0 on new proposal (idx0 is now key3)", e.approve_full(&n1, 0));
    rep.reject("old key1 as idx1 on new proposal (idx1 is now key4)", e.approve_full(&n1, 1));
    rep.reject("old key2 as idx2 (n=2 now)", e.approve_full(&n1, 2));
    // replaying old signature of p2 (same action, different id/version) on a new identical proposal
    let n2 = e.propose(&act_setauth(&x, &na)).unwrap();
    let old_sig_p2 = Env::sign_msg(&e.sks[0], &{
        // message as it was for p2 (version 0)
        let mut m = e.message(&gov, &p2);
        m.truncate(m.len());
        m
    });
    rep.reject("p2's old-version signature replayed on identical new proposal", e.approve_with_sig(gov, &n2, 0, &old_sig_p2, false));
    // New keys work (control)
    let sks = e.sks.clone();
    let m = e.message(&gov, &n1);
    let sig3 = Env::sign_msg(&sks[3], &m);
    rep.accept("control: new key3 approves on new proposal", e.approve_with_sig(gov, &n1, 0, &sig3, false));
    rep.accept("control: execute n1 (thr 1, tl 0)", e.execute_simple(&n1, sa()));
    let d = e.data(&gov);
    rep.check("gov keys[2..] zeroed, n=2, thr=1", d[41] == 2 && d[40] == 1 && d[68 + 64..228].iter().all(|b| *b == 0), format!("{:?}", &d[40..42]));
    // rotating to identical config still bumps version
    let before = u64::from_le_bytes(e.data(&gov)[58..66].try_into().unwrap());
    let same = e.propose(&act_config(1, 2, 0, &[e.pks[3], e.pks[4]])).unwrap();
    let other = e.propose(&act_setauth(&x, &na)).unwrap();
    e.approve_with_sig(gov, &same, 0, &Env::sign_msg(&sks[3], &e.message(&gov, &same)), false).unwrap();
    e.approve_with_sig(gov, &other, 0, &Env::sign_msg(&sks[3], &e.message(&gov, &other)), false).unwrap();
    e.execute_simple(&same, vec![]).unwrap();
    let after = u64::from_le_bytes(e.data(&gov)[58..66].try_into().unwrap());
    rep.check("identical-config SetConfig still bumps version", after == before + 1, format!("{before}->{after}"));
    rep.reject("proposal approved before an identical-config SetConfig is voided", e.execute_simple(&other, sa()));
    rep.done();
}
