use harness::*;
use solana_sdk::{instruction::AccountMeta, pubkey::Pubkey, signature::Keypair, signer::Signer, system_program};

fn elf(mark: u8) -> Vec<u8> {
    let mut v = read("../qraft_pq_gov.so");
    v.extend_from_slice(&[mark; 16]);
    v
}
fn marker(e: &Env, p: &Pubkey) -> u8 {
    let d = e.pd_elf(p);
    d[read("../qraft_pq_gov.so").len()]
}
fn approved(e: &mut Env, action: &[u8], k: usize) -> Pubkey {
    let p = e.propose(action).unwrap();
    for i in 0..k {
        e.approve_full(&p, i).unwrap();
    }
    p
}

#[test]
fn prop_d_execute_exact_action() {
    let mut rep = Rep::new("d");
    let mut e = Env::new(1, 1, 2, 1, 0); // 1-of-2, no timelock: focus on account substitution
    let g2 = e.add_gov(5, 2, 2, 1, 0);
    let cap = read("../qraft_pq_gov.so").len() + 64;
    let (x, y, z, w) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
    let atk = Keypair::new();
    e.svm.airdrop(&atk.pubkey(), 10_000_000_000).unwrap();
    let base = read("../qraft_pq_gov.so");
    e.add_upgradeable(x, &base, Some(e.auth), cap);
    e.add_upgradeable(y, &base, Some(e.auth), cap);
    e.add_upgradeable(z, &base, Some(atk.pubkey()), cap); // attacker's own program
    e.add_upgradeable(w, &base, Some(g2.auth), cap); // other governance's program
    let (bx, by, bad, bg2) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
    e.add_buffer(bx, &elf(0xAB), e.auth);
    e.add_buffer(by, &elf(0xCD), e.auth);
    e.add_buffer(bad, &elf(0xEE), atk.pubkey());
    e.add_buffer(bg2, &elf(0x99), g2.auth);
    let spill = Pubkey::new_unique();
    let spill_atk = atk.pubkey();
    let atk_bal = e.svm.get_balance(&atk.pubkey()).unwrap();
    let (auth, gov) = (e.auth, e.gov);

    let u = approved(&mut e, &act_upgrade(&x, &bx, &spill), 1);
    let run = |e: &mut Env, p: &Pubkey, gov: Pubkey, auth: Pubkey, m: Vec<AccountMeta>| -> R {
        let ix = e.execute_metas(p, &gov, &auth, m);
        e.tx(vec![ix], &[])
    };
    let mk = |prog: &Pubkey, pd: &Pubkey, buf: &Pubkey, sp: &Pubkey| -> Vec<AccountMeta> {
        vec![
            AccountMeta::new(*pd, false),
            AccountMeta::new(*prog, false),
            AccountMeta::new(*buf, false),
            AccountMeta::new(*sp, false),
            AccountMeta::new_readonly(solana_sdk::sysvar::rent::id(), false),
            AccountMeta::new_readonly(solana_sdk::sysvar::clock::id(), false),
            AccountMeta::new_readonly(solana_sdk::bpf_loader_upgradeable::id(), false),
        ]
    };
    let pdx = Env::pd_of(&x);
    let pdy = Env::pd_of(&y);
    // --- upgrade: substitutions that must all fail
    rep.reject("upgrade: program Y instead of X (full Y set)", run(&mut e, &u, gov, auth, mk(&y, &pdy, &bx, &spill)));
    rep.reject("upgrade: program Y with X's programdata", run(&mut e, &u, gov, auth, mk(&y, &pdx, &bx, &spill)));
    rep.reject("upgrade: program X with Y's programdata", run(&mut e, &u, gov, auth, mk(&x, &pdy, &bx, &spill)));
    rep.reject("upgrade: buffer BY instead of BX", run(&mut e, &u, gov, auth, mk(&x, &pdx, &by, &spill)));
    rep.reject("upgrade: attacker-authority buffer", run(&mut e, &u, gov, auth, mk(&x, &pdx, &bad, &spill)));
    rep.reject("upgrade: spill redirected to attacker", run(&mut e, &u, gov, auth, mk(&x, &pdx, &bx, &spill_atk)));
    rep.reject("upgrade: spill redirected to a different account", run(&mut e, &u, gov, auth, mk(&x, &pdx, &bx, &Pubkey::new_unique())));
    rep.reject("upgrade: wrong authority PDA (gov2's)", run(&mut e, &u, gov, g2.auth, mk(&x, &pdx, &bx, &spill)));
    rep.reject("upgrade: authority = attacker key", run(&mut e, &u, gov, atk.pubkey(), mk(&x, &pdx, &bx, &spill)));
    rep.reject("upgrade: gov2 passed with gov1 proposal", run(&mut e, &u, g2.gov, g2.auth, mk(&x, &pdx, &bx, &spill)));
    let mut m = mk(&x, &pdx, &bx, &spill);
    m[3].is_writable = false;
    rep.reject("upgrade: spill read-only", run(&mut e, &u, gov, auth, m));
    let mut m = mk(&x, &pdx, &bx, &spill);
    m.pop();
    rep.reject("upgrade: loader program omitted", run(&mut e, &u, gov, auth, m));
    rep.check("nothing changed yet: X marker none, X authority PDA", marker(&e, &x) == 0 && e.pd_authority(&x) == Some(auth), format!("{}", marker(&e, &x)));
    // legit but with Y, Z, W sets also present in the tx (extra accounts must not matter)
    let mut m = mk(&x, &pdx, &bx, &spill);
    m.extend(mk(&y, &pdy, &by, &spill));
    m.extend(mk(&z, &Env::pd_of(&z), &bad, &spill_atk));
    let bal_spill = e.svm.get_balance(&bx).unwrap();
    rep.accept("upgrade: correct accounts + extra Y/Z account sets", run(&mut e, &u, gov, auth, m));
    rep.check("X upgraded to BX content", marker(&e, &x) == 0xAB, format!("{:#x}", marker(&e, &x)));
    rep.check("Y untouched", marker(&e, &y) == 0 && e.pd_authority(&y) == Some(auth), "".into());
    rep.check("Z untouched", marker(&e, &z) == 0, "".into());
    rep.check("spill received buffer lamports (action's spill)", e.svm.get_balance(&spill) == Some(bal_spill), format!("{:?} vs {bal_spill}", e.svm.get_balance(&spill)));
    rep.check("attacker balance unchanged", e.svm.get_balance(&atk.pubkey()) == Some(atk_bal), "".into());
    rep.reject("upgrade: replay execute", run(&mut e, &u, gov, auth, mk(&x, &pdx, &bx, &spill)));

    // action that names an attacker-authority buffer: signers' choice, but loader must refuse
    let ub = approved(&mut e, &act_upgrade(&y, &bad, &spill), 1);
    rep.reject("upgrade: signed action names buffer not controlled by PDA", run(&mut e, &ub, gov, auth, mk(&y, &pdy, &bad, &spill)));
    // action naming program whose authority is not the PDA
    let uz = approved(&mut e, &act_upgrade(&z, &by, &spill), 1);
    rep.reject("upgrade: action names program whose authority is attacker (Z)", run(&mut e, &uz, gov, auth, mk(&z, &Env::pd_of(&z), &by, &spill)));
    let uw = approved(&mut e, &act_upgrade(&w, &by, &spill), 1);
    rep.reject("upgrade: action names gov2's program (W) via gov1", run(&mut e, &uw, gov, auth, mk(&w, &Env::pd_of(&w), &by, &spill)));
    rep.check("Z/W unchanged", marker(&e, &z) == 0 && marker(&e, &w) == 0, "".into());
    // upgrading the governance program itself is not possible (not upgradeable under litesvm add_program); skip.

    // --- set authority
    let n1 = Pubkey::new_unique();
    let sa = approved(&mut e, &act_setauth(&y, &n1), 1);
    let sam = |p: &Pubkey, n: Option<&Pubkey>| Env::setauth_metas(p, n);
    rep.reject("setauth(Y): metas for X", run(&mut e, &sa, gov, auth, sam(&x, Some(&n1))));
    rep.reject("setauth(Y): new authority = attacker", run(&mut e, &sa, gov, auth, sam(&y, Some(&atk.pubkey()))));
    rep.reject("setauth(Y): new authority omitted (would freeze or no-op)", run(&mut e, &sa, gov, auth, sam(&y, None)));
    rep.reject("setauth(Y): X programdata with Y program", run(&mut e, &sa, gov, auth, {
        let mut m = sam(&y, Some(&n1));
        m[0] = AccountMeta::new(pdx, false);
        m
    }));
    rep.reject("setauth(Y): wrong authority PDA", run(&mut e, &sa, gov, g2.auth, sam(&y, Some(&n1))));
    rep.check("X,Y authorities unchanged", e.pd_authority(&x) == Some(auth) && e.pd_authority(&y) == Some(auth), "".into());
    let mut m = sam(&y, Some(&n1));
    m.extend(sam(&x, Some(&atk.pubkey()))); // X's metas also supplied; X must not change
    rep.accept("setauth(Y): correct + X metas also present", run(&mut e, &sa, gov, auth, m));
    rep.check("Y authority == n1", e.pd_authority(&y) == Some(n1), format!("{:?}", e.pd_authority(&y)));
    rep.check("X authority still PDA", e.pd_authority(&x) == Some(auth), format!("{:?}", e.pd_authority(&x)));
    // a program whose authority is not the PDA
    let saz = approved(&mut e, &act_setauth(&z, &n1), 1);
    rep.reject("setauth(Z): attacker-authority program", run(&mut e, &saz, gov, auth, sam(&z, Some(&n1))));
    // freeze
    let fr = approved(&mut e, &act_setauth(&x, &Pubkey::default()), 1);
    rep.reject("freeze(X): metas for another program", run(&mut e, &fr, gov, auth, sam(&w, None)));
    rep.reject("freeze(X): passing a non-zero new authority account does not matter", run(&mut e, &fr, gov, g2.auth, sam(&x, None)));
    rep.accept("freeze(X)", run(&mut e, &fr, gov, auth, sam(&x, None)));
    rep.check("X frozen (authority None)", e.pd_authority(&x).is_none(), format!("{:?}", e.pd_authority(&x)));
    let ux = approved(&mut e, &act_upgrade(&x, &bx, &spill), 1);
    rep.reject("upgrade after freeze", run(&mut e, &ux, gov, auth, mk(&x, &pdx, &bx, &spill)));
    let _ = (system_program::ID, bg2);
    rep.done();
}
