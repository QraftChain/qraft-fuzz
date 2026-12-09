use harness::*;
use solana_sdk::{pubkey::Pubkey, signature::Keypair, signer::Signer};

#[test]
fn baseline() {
    let mut rep = Rep::new("baseline");
    let mut e = Env::new(1, 1, 3, 2, 100);
    let prog_x = Pubkey::new_unique();
    let cap = read("../qraft_pq_gov.so").len() + 64;
    let target = read("../qraft_pq_gov.so");
    e.add_upgradeable(prog_x, &target, Some(e.auth), cap);
    let mut new_elf = read("../qraft_pq_gov.so"); new_elf.extend_from_slice(&[0xAB; 16]);
    let buf = Pubkey::new_unique();
    e.add_buffer(buf, &new_elf, e.auth);
    let spill = Pubkey::new_unique();
    let prop = e.propose(&act_upgrade(&prog_x, &buf, &spill)).expect("propose");
    let t = std::time::Instant::now();
    rep.accept("approve signer0", e.approve_full(&prop, 0));
    println!("one approval took {:?}", t.elapsed());
    rep.reject("execute with 1 of 2", e.execute_simple(&prop, Env::upgrade_metas(&prog_x, &buf, &spill)));
    rep.accept("approve signer2", e.approve_full(&prop, 2));
    let (ap, st, ready) = e.approvals(&prop);
    rep.check("ready_at = now+100", ready == e.now() + 100 && ap == 5 && st == 0, format!("{ap} {st} {ready}"));
    rep.reject("execute before timelock", e.execute_simple(&prop, Env::upgrade_metas(&prog_x, &buf, &spill)));
    e.set_time(T0 + 100);
    let before = e.svm.get_balance(&buf).unwrap();
    rep.accept("execute at ready_at", e.execute_simple(&prop, Env::upgrade_metas(&prog_x, &buf, &spill)));
    rep.check("elf replaced", e.pd_elf(&prog_x)[..new_elf.len()] == new_elf[..], "elf".into());
    rep.check("spill got buffer lamports", e.svm.get_balance(&spill) == Some(before), format!("{:?} vs {}", e.svm.get_balance(&spill), before));
    rep.check("authority unchanged", e.pd_authority(&prog_x) == Some(e.auth), "".into());
    let _ = Keypair::new().pubkey();
    rep.done();
}
