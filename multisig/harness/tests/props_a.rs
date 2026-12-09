use harness::*;
use solana_sdk::{
    account::Account, instruction::AccountMeta, pubkey::Pubkey, signature::Keypair, signer::Signer, system_program,
};

fn funded(e: &mut Env) -> Keypair {
    let k = Keypair::new();
    e.svm.airdrop(&k.pubkey(), 10_000_000).unwrap();
    k
}
fn is32(r: &R) -> bool {
    match r {
        Err(f) => f.meta.logs.iter().any(|l| l.contains("0x20")),
        _ => false,
    }
}

#[test]
fn prop_a_unapproved_never_executes() {
    let mut rep = Rep::new("a");
    let x = Pubkey::new_unique();
    let newauth = Pubkey::new_unique();
    let mut e = Env::new(1, 1, 3, 2, 100);
    let gov = e.gov;
    let a = e.propose(&act_setauth(&x, &newauth)).unwrap(); // id 0
    let b = e.propose(&act_setauth(&x, &newauth)).unwrap(); // id 1, same action
    let msg_a = e.message(&gov, &a);
    let sig_a0 = Env::sign_msg(&e.sks[0], &msg_a);
    let sig_a1 = Env::sign_msg(&e.sks[1], &msg_a);
    let mut rng = Rng(0x1234_5678_9abc_def1);

    // ---- a1 fuzzed signatures
    for i in 0..12 {
        let g = rng.bytes(SIG);
        rep.reject(&format!("random signature #{i}"), e.approve_with_sig(gov, &a, 0, &g, false));
    }
    rep.reject("all-zero signature", e.approve_with_sig(gov, &a, 0, &vec![0u8; SIG], false));
    rep.reject("all-0xff signature", e.approve_with_sig(gov, &a, 0, &vec![0xffu8; SIG], false));
    // valid signature but over a different message (id 1 sig used for id 0)
    let sig_b0 = Env::sign_msg(&e.sks[0], &e.message(&gov, &b));
    rep.reject("valid sig of proposal B replayed on A", e.approve_with_sig(gov, &a, 0, &sig_b0, false));
    // ---- a2 bit flips
    let mut fixed: Vec<usize> = vec![0, 5, 15, 16, 100, 127, 16 + 112 * 16 + 3, 16 + 112 * 32 + 111, 3712, 3712 + 300, 3712 + 560 + 5, 3712 + 608 * 10 + 17, 3712 + 608 * 21 + 559, 3712 + 608 * 21 + 607, SIG - 1];
    for _ in 0..25 {
        fixed.push(rng.below(SIG));
    }
    let mut c32 = 0;
    let mut other = 0;
    for &pos in &fixed {
        let mut s = sig_a0.clone();
        s[pos] ^= 1 << rng.below(8);
        let r = e.approve_with_sig(gov, &a, 0, &s, false);
        if is32(&r) {
            c32 += 1;
        } else if r.is_err() {
            other += 1;
        }
        rep.reject(&format!("bitflip byte {pos}"), r);
    }
    println!("  [a] bitflip rejections: {c32} at Invalid-SLH-DSA (0x20), {other} other errors");
    // a rogue-byte flip in the 2 bits of md unused by the verifier does not exist in the sig itself (all bytes consumed).
    rep.check("no approvals recorded after fuzzing", e.approvals(&a) == (0, 0, 0), format!("{:?}", e.approvals(&a)));

    // positive control: a valid signature is accepted
    rep.accept("control: valid sig, signer 0, prop A", e.approve_with_sig(gov, &a, 0, &sig_a0, false));
    rep.check("approvals==1", e.approvals(&a) == (1, 0, 0), format!("{:?}", e.approvals(&a)));
    rep.reject("execute with 1<2 approvals", e.execute_simple(&a, Env::setauth_metas(&x, Some(&newauth))));

    // ---- a3 upload ordering
    let up = funded(&mut e);
    let st = e.make_stage(&up, 1, &b).unwrap();
    let sk = st.pubkey();
    let ix = e.upload_ix(&up.pubkey(), &sk, 10, &[1, 2, 3]);
    rep.reject("upload non-sequential first offset", e.tx(vec![ix], &[&up]));
    let ix = e.upload_ix(&up.pubkey(), &sk, 0, &[1, 2, 3]);
    rep.accept("upload offset 0", e.tx(vec![ix], &[&up]));
    let ix = e.upload_ix(&up.pubkey(), &sk, 0, &[9, 9, 9]);
    rep.reject("upload overwrite offset 0 again", e.tx(vec![ix], &[&up]));
    let other = funded(&mut e);
    let ix = e.upload_ix(&other.pubkey(), &sk, 3, &[9, 9, 9]);
    rep.reject("upload by non-uploader signer", e.tx(vec![ix], &[&other]));
    let mut ix = e.upload_ix(&up.pubkey(), &sk, 3, &[9, 9, 9]);
    ix.accounts[0].is_signer = false;
    rep.reject("upload with uploader not signing", e.tx(vec![ix], &[]));
    let s = e.seal_ix(&sk, &b, &gov);
    rep.reject("seal with incomplete signature", e.tx(vec![s], &[]));
    let ix = e.upload_ix(&up.pubkey(), &sk, 3, &vec![7u8; 900]);
    let _ = e.tx(vec![ix], &[&up]);
    // fill to exactly the end then overflow
    let ix = e.upload_ix(&up.pubkey(), &sk, 3 + 900, &vec![7u8; SIG]);
    rep.reject("upload past signature end", e.tx(vec![ix], &[&up]));
    // upload after seal, on a valid sealed stage
    let sig_b1 = Env::sign_msg(&e.sks[1], &e.message(&gov, &b));
    let st2 = e.make_stage(&up, 1, &b).unwrap();
    e.upload_all(&up, &st2.pubkey(), &sig_b1).unwrap();
    let s = e.seal_ix(&st2.pubkey(), &b, &gov);
    rep.accept("seal valid stage", e.tx(vec![s], &[]));
    let ix = e.upload_ix(&up.pubkey(), &st2.pubkey(), 0, &[0u8; 8]);
    rep.reject("upload after seal (offset 0)", e.tx(vec![ix], &[&up]));
    let ix = e.upload_ix(&up.pubkey(), &st2.pubkey(), SIG as u32, &[0u8; 1]);
    rep.reject("upload after seal (offset=end)", e.tx(vec![ix], &[&up]));
    let s = e.seal_ix(&st2.pubkey(), &b, &gov);
    rep.reject("seal twice", e.tx(vec![s], &[]));

    // ---- a4 verify phases (st2 sealed, phase 0)
    let v = |e: &Env, c: u8, p: u8| e.verify_ix(&st2.pubkey(), c, p);
    let i = v(&e, 1, 5);
    rep.reject("verify skipped phase 5 at 0", e.tx(vec![i], &[]));
    let i = v(&e, 0, 0);
    rep.reject("verify count 0", e.tx(vec![i], &[]));
    let i = v(&e, 5, 0);
    rep.reject("verify count 5", e.tx(vec![i], &[]));
    let i = v(&e, 1, 255);
    rep.reject("verify phase 255", e.tx(vec![i], &[]));
    let i = v(&e, 1, 0);
    rep.accept("verify phase 0", e.tx(vec![i], &[]));
    let i = v(&e, 1, 0);
    rep.reject("verify repeated phase 0", e.tx(vec![i], &[]));
    let i = v(&e, 1, 2);
    rep.reject("verify skip ahead to 2 at phase 1", e.tx(vec![i], &[]));
    let ap = e.approve_ix(&st2.pubkey(), &b, &gov);
    rep.reject("approve at phase 1 (state 1)", e.tx(vec![ap], &[]));
    let i = v(&e, 4, 1);
    rep.accept("verify 4 steps from phase 1", e.tx(vec![i], &[]));
    rep.check("phase now 5", e.phase(&sk_of(&st2)) == (1, 5), format!("{:?}", e.phase(&st2.pubkey())));
    for ph in 5..54u8 {
        let i = v(&e, 1, ph);
        e.tx(vec![i], &[]).unwrap();
    }
    let ap = e.approve_ix(&st2.pubkey(), &b, &gov);
    rep.reject("approve at phase 54 (one step short)", e.tx(vec![ap], &[]));
    let i = v(&e, 4, 54);
    rep.accept("final verify (count 4 clipped at done)", e.tx(vec![i], &[]));
    rep.check("state 2 phase 55", e.phase(&st2.pubkey()) == (2, 55), format!("{:?}", e.phase(&st2.pubkey())));
    let i = v(&e, 1, 55);
    rep.reject("verify after completion", e.tx(vec![i], &[]));
    let ix = e.upload_ix(&up.pubkey(), &st2.pubkey(), 0, &[1]);
    rep.reject("upload after verified", e.tx(vec![ix], &[&up]));

    // ---- a5 cross proposal / cross gov
    // st2 is verified for B (signer 1). Try to use it on A, or with another gov.
    let ap = e.approve_ix(&st2.pubkey(), &a, &gov);
    rep.reject("stage bound to B used to approve A", e.tx(vec![ap], &[]));
    let g2 = e.add_gov(1, 2, 3, 2, 100); // same keyset, different gov
    let a2 = e.propose_on(g2.gov, &act_setauth(&x, &newauth)).unwrap();
    let ap = e.approve_ix(&st2.pubkey(), &b, &g2.gov);
    rep.reject("stage(B,gov1) approve with gov2", e.tx(vec![ap], &[]));
    let ap = e.approve_ix(&st2.pubkey(), &a2, &g2.gov);
    rep.reject("stage(B,gov1) approve prop of gov2/gov2", e.tx(vec![ap], &[]));
    let ap = e.approve_ix(&st2.pubkey(), &a2, &gov);
    rep.reject("stage(B,gov1) approve prop of gov2/gov1", e.tx(vec![ap], &[]));
    // stage bound to gov2 prop, seal with gov1
    let st3 = e.make_stage(&up, 0, &a2).unwrap();
    let sg = Env::sign_msg(&e.sks[0], &e.message(&g2.gov, &a2));
    e.upload_all(&up, &st3.pubkey(), &sg).unwrap();
    let s = e.seal_ix(&st3.pubkey(), &a2, &gov);
    rep.reject("seal gov2-prop with gov1", e.tx(vec![s], &[]));
    let s = e.seal_ix(&st3.pubkey(), &b, &gov);
    rep.reject("seal stage bound to gov2-prop with gov1 prop B", e.tx(vec![s], &[]));
    // cross-gov signature replay: same keys, same action, same id/version, different gov key
    let sg1 = Env::sign_msg(&e.sks[0], &e.message(&gov, &a)); // valid for (gov1,A)
    rep.reject("sig valid for gov1/A replayed on gov2/A2", e.approve_with_sig(g2.gov, &a2, 0, &sg1, false));
    rep.accept("control: sig for gov2/A2 accepted in gov2", e.approve_with_sig(g2.gov, &a2, 0, &sg, false));
    rep.check("gov1 prop A still has only 1 approval", e.approvals(&a) == (1, 0, 0), format!("{:?}", e.approvals(&a)));

    // ---- a6 signer index
    rep.reject("sig by key0 submitted as idx1", e.approve_with_sig(gov, &a, 1, &sig_a0, false));
    rep.reject("sig by key1 submitted as idx0", e.approve_with_sig(gov, &a, 0, &sig_a1, false));
    let sig_a4 = Env::sign_msg(&e.sks[4], &msg_a);
    rep.reject("outsider key4 sig as idx2", e.approve_with_sig(gov, &a, 2, &sig_a4, false));
    rep.reject("idx 3 (>= n=3) with key3 sig", {
        let s3 = Env::sign_msg(&e.sks[3], &msg_a);
        e.approve_with_sig(gov, &a, 3, &s3, false)
    });
    let upk = funded(&mut e);
    let bad = e.make_stage(&upk, 5, &a);
    rep.reject("init_stage idx 5", bad.map(|_| unreachable_meta()));

    // ---- a7 reuse after record
    let c = e.propose(&act_setauth(&x, &newauth)).unwrap();
    let sig_c0 = Env::sign_msg(&e.sks[0], &e.message(&gov, &c));
    let stc = e.make_stage(&up, 0, &c).unwrap();
    e.upload_all(&up, &stc.pubkey(), &sig_c0).unwrap();
    let s = e.seal_ix(&stc.pubkey(), &c, &gov);
    e.tx(vec![s], &[]).unwrap();
    e.verify_all(&stc.pubkey()).unwrap();
    let ap = e.approve_ix(&stc.pubkey(), &c, &gov);
    rep.accept("approve stage once", e.tx(vec![ap], &[]));
    let ap = e.approve_ix(&stc.pubkey(), &c, &gov);
    rep.reject("approve same stage twice", e.tx(vec![ap], &[]));
    let ix = e.upload_ix(&up.pubkey(), &stc.pubkey(), 0, &[1]);
    rep.reject("upload to consumed stage", e.tx(vec![ix], &[&up]));
    let s = e.seal_ix(&stc.pubkey(), &c, &gov);
    rep.reject("seal consumed stage", e.tx(vec![s], &[]));
    let i = e.verify_ix(&stc.pubkey(), 1, 55);
    rep.reject("verify consumed stage", e.tx(vec![i], &[]));
    let i = e.init_stage_ix(&up.pubkey(), &stc.pubkey(), &a, 1);
    rep.reject("re-init consumed stage for another proposal", e.tx(vec![i], &[&up, &stc]));
    rep.check("C approvals==1", e.approvals(&c) == (1, 0, 0), format!("{:?}", e.approvals(&c)));
    // close then reuse
    let ci = e.close_ix(&up.pubkey(), &stc.pubkey());
    rep.accept("close consumed stage by uploader", e.tx(vec![ci], &[&up]));
    let ap = e.approve_ix(&stc.pubkey(), &c, &gov);
    rep.reject("approve closed stage", e.tx(vec![ap], &[]));
    // close within same tx as approve ordering: close then approve in one tx
    let stc2 = e.make_stage(&up, 1, &c).unwrap();
    let sig_c1 = Env::sign_msg(&e.sks[1], &e.message(&gov, &c));
    e.upload_all(&up, &stc2.pubkey(), &sig_c1).unwrap();
    let s = e.seal_ix(&stc2.pubkey(), &c, &gov);
    e.tx(vec![s], &[]).unwrap();
    e.verify_all(&stc2.pubkey()).unwrap();
    let ci = e.close_ix(&up.pubkey(), &stc2.pubkey());
    let ap = e.approve_ix(&stc2.pubkey(), &c, &gov);
    rep.reject("close then approve in one tx", e.tx(vec![ci, ap], &[&up]));

    // ---- a8 two stages same signer
    let d = e.propose(&act_setauth(&x, &newauth)).unwrap();
    e.approve_full(&d, 0).unwrap();
    e.approve_full(&d, 0).unwrap();
    rep.check("two stages same signer count once", e.approvals(&d) == (1, 0, 0), format!("{:?}", e.approvals(&d)));
    e.set_time(T0 + 10_000);
    rep.reject("execute with duplicate-signer approvals", e.execute_simple(&d, Env::setauth_metas(&x, Some(&newauth))));
    e.set_time(T0);

    // ---- a9 close_stage by others
    let victim = funded(&mut e);
    let atk = funded(&mut e);
    let sv = e.make_stage(&victim, 0, &d).unwrap();
    let bal = e.svm.get_balance(&sv.pubkey()).unwrap();
    let ci = e.close_ix(&atk.pubkey(), &sv.pubkey());
    rep.reject("close by attacker (own key as uploader)", e.tx(vec![ci], &[&atk]));
    let ci = e.close_ix(&victim.pubkey(), &sv.pubkey());
    let mut ci2 = ci.clone();
    ci2.accounts[0].is_signer = false;
    rep.reject("close with victim key not signing", e.tx(vec![ci2], &[]));
    let ci = e.close_ix(&sv.pubkey(), &sv.pubkey());
    rep.reject("close uploader==stage", e.tx(vec![ci], &[&sv]));
    let payer_pk = e.payer.pubkey();
    let ci = e.close_ix(&payer_pk, &sv.pubkey());
    rep.reject("close by fee payer (not uploader)", e.tx(vec![ci], &[]));
    rep.check("stage lamports intact", e.svm.get_balance(&sv.pubkey()) == Some(bal), "".into());
    let ci = e.close_ix(&victim.pubkey(), &sv.pubkey());
    let vb = e.svm.get_balance(&victim.pubkey()).unwrap();
    rep.accept("control: uploader closes own stage", e.tx(vec![ci], &[&victim]));
    rep.check("rent returned to uploader", e.svm.get_balance(&victim.pubkey()) == Some(vb + bal), "".into());
    // close a non-stage account (gov/prop) as uploader
    let ci = e.close_ix(&atk.pubkey(), &gov);
    rep.reject("close_stage on gov account", e.tx(vec![ci], &[&atk]));
    let ci = e.close_ix(&atk.pubkey(), &d);
    rep.reject("close_stage on proposal account", e.tx(vec![ci], &[&atk]));

    // ---- a10 foreign owners / look-alikes
    let foreign = Pubkey::new_unique();
    let real_stage = e.data(&st2.pubkey());
    for (label, owner) in [("attacker program", foreign), ("system program", system_program::ID)] {
        let fk = Pubkey::new_unique();
        let mut data = real_stage.clone();
        data[73] = 2;
        data[110] = 55;
        data[40..72].copy_from_slice(b.as_ref());
        data[72] = 1;
        data[78..110].copy_from_slice(&e.pks[1]);
        e.svm.set_account(fk, Account { lamports: 1_000_000_000, data, owner, executable: false, rent_epoch: 0 }).unwrap();
        let ap = e.approve_ix(&fk, &b, &gov);
        rep.reject(&format!("approve with fake verified stage owned by {label}"), e.tx(vec![ap], &[]));
        let i = e.verify_ix(&fk, 1, 55);
        rep.reject(&format!("verify on fake stage owned by {label}"), e.tx(vec![i], &[]));
    }
    // stage owned by the other program (pqgov-style program id) with correct magic: attacker-owned
    let prog_other = Pubkey::new_unique();
    // fake prop with approvals/ready already set, magic ok, owned by attacker
    let mut pd = e.data(&d);
    pd[56] = 7;
    pd[58..66].copy_from_slice(&1i64.to_le_bytes());
    let fp = Pubkey::new_unique();
    e.svm.set_account(fp, Account { lamports: 10_000_000, data: pd.clone(), owner: prog_other, executable: false, rent_epoch: 0 }).unwrap();
    rep.reject("execute fake prop (attacker-owned, approved+ready)", e.execute_simple(&fp, Env::setauth_metas(&x, Some(&newauth))));
    // fake prop at the REAL prop address is impossible; fake prop owned by program at wrong key (harness-only)
    let fp2 = Pubkey::new_unique();
    e.svm.set_account(fp2, Account { lamports: 10_000_000, data: pd, owner: e.prog, executable: false, rent_epoch: 0 }).unwrap();
    rep.reject("execute program-owned fake prop at non-PDA key (harness-only)", e.execute_simple(&fp2, Env::setauth_metas(&x, Some(&newauth))));
    // fake gov: attacker keys, threshold 1, attacker-owned and program-owned (non-PDA)
    let mut gd = e.data(&gov);
    gd[40] = 1;
    let fg = Pubkey::new_unique();
    for (label, owner) in [("attacker-owned", prog_other), ("program-owned non-PDA (harness-only)", e.prog)] {
        e.svm.set_account(fg, Account { lamports: 10_000_000, data: gd.clone(), owner, executable: false, rent_epoch: 0 }).unwrap();
        let ix = e.execute_metas(&d, &fg, &e.auth.clone(), Env::setauth_metas(&x, Some(&newauth)));
        rep.reject(&format!("execute with fake gov {label}"), e.tx(vec![ix], &[]));
        let ap = e.approve_ix(&st2.pubkey(), &b, &fg);
        rep.reject(&format!("approve with fake gov {label}"), e.tx(vec![ap], &[]));
        let s = e.seal_ix(&st3.pubkey(), &a2, &fg);
        rep.reject(&format!("seal with fake gov {label}"), e.tx(vec![s], &[]));
        let pi = e.propose_ix(&fg, &Pubkey::new_unique(), &act_setauth(&x, &newauth));
        rep.reject(&format!("propose with fake gov {label}"), e.tx(vec![pi], &[]));
    }
    // zero-data program-owned accounts of gov/prop sizes
    for (label, sz) in [("GOV_BYTES", GOV_BYTES), ("PROP_BYTES", PROP_BYTES)] {
        let k = Pubkey::new_unique();
        e.svm.set_account(k, Account { lamports: 10_000_000, data: vec![0; sz], owner: e.prog, executable: false, rent_epoch: 0 }).unwrap();
        let ix = e.execute_metas(&k, &gov, &e.auth.clone(), vec![]);
        rep.reject(&format!("execute with zeroed {label} account as prop"), e.tx(vec![ix], &[]));
    }
    // arg order swaps
    let ix = e.execute_metas(&gov, &d, &e.auth.clone(), vec![]);
    rep.reject("execute with prop/gov swapped", e.tx(vec![ix], &[]));
    let ap = e.approve_ix(&st2.pubkey(), &gov, &b);
    rep.reject("approve with gov/prop swapped", e.tx(vec![ap], &[]));
    let ap = e.approve_ix(&st2.pubkey(), &st2.pubkey(), &gov);
    rep.reject("approve with stage as prop", e.tx(vec![ap], &[]));
    let _ = AccountMeta::new(gov, false);
    let _ = sk_of(&st);
    rep.done();
}

fn sk_of(k: &Keypair) -> Pubkey {
    k.pubkey()
}
fn unreachable_meta() -> litesvm::types::TransactionMetadata {
    litesvm::types::TransactionMetadata::default()
}
