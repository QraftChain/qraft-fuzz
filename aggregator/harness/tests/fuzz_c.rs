//! Property (c): staged root actions. No replay, deadline enforced, no hijack, partial/wrong signatures never execute,
//! close_stage pays rent only to the right payer.
use harness::*;
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::time::Instant;

macro_rules! ex { ($c:ident, $what:expr, $got:expr, $want:expr) => {{ let g: String = ($got).to_string(); let wn: String = ($want).to_string(); let wh: String = ($what).to_string(); $c.expect(&wh, &g, &wn); }}; }
struct Ctx { w: World, cases: u64, viol: Vec<String>, cu_phase: Vec<u64> }
impl Ctx {
    fn bad(&mut self, s: String) { println!("VIOLATION {s}"); self.viol.push(s); }
    fn act(&self, deadline: i64, body: &[u8]) -> Vec<u8> { let mut a = deadline.to_le_bytes().to_vec(); a.extend_from_slice(body); a }
    fn bump_body() -> Vec<u8> { vec![5u8] }
    fn new_stage(&mut self, payer: &Keypair, act: &[u8]) -> Keypair {
        let st = Keypair::new();
        let ixs = self.w.create_stage_ix(payer, &st, act);
        let r = send(&mut self.w.svm, &ixs, payer, &[&st]);
        assert!(r.is_ok(), "stage create: {}", log_of(&r));
        st
    }
    fn upload(&mut self, payer: &Keypair, st: &Keypair, sig: &[u8]) {
        for ch in self.w.upload_ixs(&payer.pubkey(), &st.pubkey(), sig).chunks(4) { let r = send(&mut self.w.svm, ch, payer, &[]); assert!(r.is_ok(), "{}", log_of(&r)); }
    }
    fn state(&self, st: &Address) -> Option<u8> { self.w.svm.get_account(st).filter(|a| a.data.len() > 72).map(|a| a.data[72]) }
    /// Runs verify until done or error. Returns (reached_state2, error)
    fn verify_all(&mut self, payer: &Keypair, st: &Keypair, chunk: u8) -> (bool, String) {
        for _ in 0..30 {
            let ix = self.w.verify_ix(&payer.pubkey(), &st.pubkey(), chunk);
            let r = send(&mut self.w.svm, &[ix], payer, &[]);
            match &r {
                Ok(m) => { if m.logs.iter().any(|l| l.contains("signature verified")) { return (true, "ok".into()); } self.cu_phase.push(m.compute_units_consumed / chunk as u64); }
                Err(e) => return (false, match custom_err(&r) { Some(c) => format!("Custom({c})"), None => format!("{:?}", e.err) }),
            }
        }
        (false, "never finished".into())
    }
    fn exec(&mut self, payer: &Keypair, st: &Keypair, extra: &[AccountMeta]) -> String {
        let ix = self.w.execute_ix(&payer.pubkey(), &st.pubkey(), extra);
        let r = send(&mut self.w.svm, &[ix], payer, &[]);
        if r.is_ok() { "ok".into() } else { match custom_err(&r) { Some(c) => format!("Custom({c})"), None => format!("{:?}", r.unwrap_err().err) } }
    }
    fn expect(&mut self, what: &str, got: &str, want: &str) { self.cases += 1; if got != want { self.bad(format!("{what}: expected {want}, got {got}")); } else { println!("  ok  {what}: {got}"); } }
    fn nonce(&self) -> u64 { self.w.vault_nonce() }
}

#[test]
fn staged_actions() {
    let t0 = Instant::now();
    let mut c = Ctx { w: World::new(33), cases: 0, viol: vec![], cu_phase: vec![] };
    let admin = c.w.admin.insecure_clone();
    let mallory = c.w.attacker.insecure_clone();
    println!("setup {:?}", t0.elapsed());

    // ---- C1/C2: happy path then replay ----
    let n0 = c.nonce();
    let act = c.act(NOW + 500, &Ctx::bump_body());
    let t1 = Instant::now();
    let sig = c.w.sign(n0, &act);
    println!("sign took {:?}", t1.elapsed());
    let st = c.new_stage(&admin, &act);
    c.upload(&admin, &st, &sig);
    let (done, e) = c.verify_all(&admin, &st, 3);
    ex!(c, "valid signature verifies", &format!("{done}/{e}"), "true/ok");
    let out = c.exec(&admin, &st, &[]);
    ex!(c, "execute BumpNonce", &out, "ok");
    ex!(c, "nonce incremented", &format!("{}", c.nonce()), &format!("{}", n0 + 1));
    ex!(c, "stage closed after execute (no data)", &format!("{}", c.w.svm.get_account(&st.pubkey()).map(|a| a.data.len()).unwrap_or(0)), "0");
    // replay: same action+signature, new stage
    let st2 = c.new_stage(&admin, &act);
    c.upload(&admin, &st2, &sig);
    let (done, e) = c.verify_all(&admin, &st2, 3);
    ex!(c, "replay of consumed signature rejected at verify", &format!("{done}/{e}"), "false/Custom(12)");
    ex!(c, "replayed stage never reaches state 2", &format!("{:?}", c.state(&st2.pubkey()).map(|s| s == 2)), "Some(false)");
    ex!(c, "execute on unverified replay stage rejected", &c.exec(&admin, &st2, &[]), "Custom(10)");
    let g = c.exec(&admin, &st, &[]);
    ex!(c, "execute on already-executed (closed) stage rejected", &(g.starts_with("InvalidAccountOwner") || g.contains("Custom(1)")).to_string(), "true");

    // ---- C3: stale nonce ----
    let n = c.nonce();
    let (a1, a2) = (c.act(NOW + 500, &Ctx::bump_body()), c.act(NOW + 501, &Ctx::bump_body()));
    let (s1, s2) = (c.w.sign(n, &a1), c.w.sign(n, &a2));
    let (sa, sb) = (c.new_stage(&admin, &a1), c.new_stage(&admin, &a2));
    c.upload(&admin, &sa, &s1); c.upload(&admin, &sb, &s2);
    let r1 = c.verify_all(&admin, &sa, 3); let r2 = c.verify_all(&admin, &sb, 3);
    ex!(c, "two stages verified for the same nonce", &format!("{}/{}", r1.0, r2.0), "true/true");
    ex!(c, "first execute ok", &c.exec(&admin, &sa, &[]), "ok");
    ex!(c, "second execute with stale nonce rejected", &c.exec(&admin, &sb, &[]), "Custom(11)");

    // ---- C4: deadline ----
    let n = c.nonce();
    let a = c.act(NOW + 100, &Ctx::bump_body()); let sg = c.w.sign(n, &a);
    let s = c.new_stage(&admin, &a); c.upload(&admin, &s, &sg);
    ex!(c, "verify", &format!("{}", c.verify_all(&admin, &s, 3).0), "true");
    set_clock(&mut c.w.svm, NOW + 101);
    ex!(c, "execute after deadline rejected", &c.exec(&admin, &s, &[]), "Custom(20)");
    ex!(c, "nonce not consumed by failed execute", &format!("{}", c.nonce()), &format!("{n}"));
    set_clock(&mut c.w.svm, NOW + 100);
    ex!(c, "execute exactly at deadline allowed", &c.exec(&admin, &s, &[]), "ok");
    set_clock(&mut c.w.svm, NOW);
    for (dl, want) in [(i64::MIN, "Custom(20)"), (-1, "Custom(20)"), (NOW - 1, "Custom(20)"), (i64::MAX, "ok")] {
        let n = c.nonce(); let a = c.act(dl, &Ctx::bump_body()); let sg = c.w.sign(n, &a);
        let s = c.new_stage(&admin, &a); c.upload(&admin, &s, &sg); let _ = c.verify_all(&admin, &s, 3);
        let got = c.exec(&admin, &s, &[]);
        ex!(c, &format!("deadline {dl}"), &got, want);
    }

    // ---- C5/C6: hijack attempts by another payer on admin stage ----
    let n = c.nonce();
    let a = c.act(NOW + 500, &Ctx::bump_body()); let sg = c.w.sign(n, &a);
    let hs = c.new_stage(&admin, &a);
    let up = c.w.upload_ixs(&admin.pubkey(), &hs.pubkey(), &sg);
    for ch in up[..4].iter() { assert!(send(&mut c.w.svm, &[ch.clone()], &admin, &[]).is_ok()); }
    let before: Account = c.w.svm.get_account(&hs.pubkey()).unwrap();
    let admin_bal = c.w.svm.get_balance(&admin.pubkey()).unwrap();
    let mut attempts: Vec<(&str, Instruction)> = vec![];
    attempts.push(("upload by other payer", Instruction { program_id: agg(), data: [vec![4u8], 0u32.to_le_bytes().to_vec(), vec![0xAA; 100]].concat(), accounts: vec![AccountMeta::new_readonly(mallory.pubkey(), true), AccountMeta::new(hs.pubkey(), false)] }));
    attempts.push(("upload naming admin without his signature", Instruction { program_id: agg(), data: [vec![4u8], 0u32.to_le_bytes().to_vec(), vec![0xAA; 100]].concat(), accounts: vec![AccountMeta::new_readonly(admin.pubkey(), false), AccountMeta::new(hs.pubkey(), false)] }));
    attempts.push(("verify by other payer", c.w.verify_ix(&mallory.pubkey(), &hs.pubkey(), 3)));
    attempts.push(("verify naming admin unsigned", Instruction { program_id: agg(), data: vec![5, 3], accounts: vec![AccountMeta::new(hs.pubkey(), false), AccountMeta::new_readonly(c.w.vault, false), AccountMeta::new_readonly(admin.pubkey(), false)] }));
    attempts.push(("close by other payer", c.w.close_ix(&mallory.pubkey(), &hs.pubkey())));
    attempts.push(("close naming admin unsigned (rent to admin, triggered by mallory)", Instruction { program_id: agg(), data: vec![7], accounts: vec![AccountMeta::new(admin.pubkey(), false), AccountMeta::new(hs.pubkey(), false)] }));
    attempts.push(("close naming admin as payer, mallory extra account", Instruction { program_id: agg(), data: vec![7], accounts: vec![AccountMeta::new(mallory.pubkey(), true), AccountMeta::new(hs.pubkey(), false), AccountMeta::new(admin.pubkey(), false)] }));
    attempts.push(("re-init_stage by other payer", Instruction { program_id: agg(), data: [vec![3u8], vec![1u8; 20]].concat(), accounts: vec![AccountMeta::new(mallory.pubkey(), true), AccountMeta::new(hs.pubkey(), true), AccountMeta::new_readonly(c.w.vault, false)] }));
    attempts.push(("execute by other payer", c.w.execute_ix(&mallory.pubkey(), &hs.pubkey(), &[])));
    for (name, ix) in attempts {
        let signers: Vec<&Keypair> = if name.contains("re-init") { vec![&hs] } else { vec![] };
        let r = send(&mut c.w.svm, &[ix], &mallory, &signers);
        c.cases += 1;
        let after = c.w.svm.get_account(&hs.pubkey()).unwrap();
        let changed = after.data != before.data || after.lamports != before.lamports || after.owner != before.owner;
        if r.is_ok() || changed || c.w.svm.get_balance(&admin.pubkey()).unwrap() != admin_bal { c.bad(format!("hijack attempt `{name}` succeeded={} changed={changed}: {}", r.is_ok(), log_of(&r))); } else { println!("  ok  {name}: rejected ({:?})", r.as_ref().err().map(|e| format!("{:?}", e.err))); }
    }
    // legit close returns rent only to admin
    let stage_lam = before.lamports; let ab = c.w.svm.get_balance(&admin.pubkey()).unwrap(); let mb = c.w.svm.get_balance(&mallory.pubkey()).unwrap();
    let cix = c.w.close_ix(&admin.pubkey(), &hs.pubkey());
    let r = send(&mut c.w.svm, &[cix], &admin, &[]);
    let (ab2, mb2) = (c.w.svm.get_balance(&admin.pubkey()).unwrap(), c.w.svm.get_balance(&mallory.pubkey()).unwrap());
    // fee = 5000 base per signature (payer only); compute-budget ix adds no signature
    ex!(c, "close by right payer returns exactly the stage rent", &format!("{}/{}", r.is_ok(), ab2 as i128 - ab as i128 + 5000 == stage_lam as i128), "true/true");
    ex!(c, "other payer balance untouched", &format!("{}", mb == mb2), "true");

    // ---- C7: partial uploads (never executes) ----
    let n = c.nonce();
    let a = c.act(NOW + 500, &Ctx::bump_body()); let sg = c.w.sign(n, &a);
    let mut partial_ok = 0;
    for skip in [0usize, 1, 3, 5, 8] {
        let mut sg2 = sg.clone();
        let (lo, hi) = (skip * 960, ((skip + 1) * 960).min(sg.len()));
        sg2[lo..hi].fill(0);
        let s = c.new_stage(&admin, &a); c.upload(&admin, &s, &sg2);
        let r = c.verify_all(&admin, &s, 21);
        let ex = c.exec(&admin, &s, &[]);
        c.cases += 1;
        if r.0 || ex == "ok" { c.bad(format!("partial upload (chunk {skip} missing) executed")); } else { partial_ok += 1; }
    }
    let mut trunc_ok = 0;
    for keep in [0usize, 960, 4000, 7855] {
        let mut sg2 = sg.clone(); sg2[keep..].fill(0);
        let s = c.new_stage(&admin, &a); c.upload(&admin, &s, &sg2);
        let r = c.verify_all(&admin, &s, 21); let ex = c.exec(&admin, &s, &[]);
        c.cases += 1;
        if r.0 || ex == "ok" { c.bad(format!("truncated upload (keep {keep}) executed")); } else { trunc_ok += 1; }
    }
    println!("  ok  partial uploads rejected: {partial_ok}/5 chunk-skips, {trunc_ok}/4 truncations");
    let s = c.new_stage(&admin, &a);
    for (off, len) in [(7856u32, 1usize), (7855, 2), (u32::MAX, 5), (u32::MAX - 2, 10), (0, 8000)] {
        let ix = Instruction { program_id: agg(), data: [vec![4u8], off.to_le_bytes().to_vec(), vec![1u8; len]].concat(), accounts: vec![AccountMeta::new_readonly(admin.pubkey(), true), AccountMeta::new(s.pubkey(), false)] };
        let r = send(&mut c.w.svm, &[ix], &admin, &[]);
        ex!(c, &format!("upload off={off} len={len} out of bounds rejected without panic"), &format!("{}/{}", r.is_err(), !log_of(&r).contains("panicked")), "true/true");
    }

    // ---- C11: state machine ----
    let n = c.nonce(); let a = c.act(NOW + 500, &Ctx::bump_body()); let sg = c.w.sign(n, &a);
    let s = c.new_stage(&admin, &a); c.upload(&admin, &s, &sg);
    ex!(c, "execute at state 0 rejected", &c.exec(&admin, &s, &[]), "Custom(10)");
    let vix = c.w.verify_ix(&admin.pubkey(), &s.pubkey(), 2);
    let _ = send(&mut c.w.svm, &[vix], &admin, &[]);
    ex!(c, "state is 1 after first verify call", &format!("{:?}", c.state(&s.pubkey())), "Some(1)");
    ex!(c, "execute at state 1 rejected", &c.exec(&admin, &s, &[]), "Custom(10)");
    let ix = Instruction { program_id: agg(), data: [vec![4u8], 0u32.to_le_bytes().to_vec(), vec![9u8; 50]].concat(), accounts: vec![AccountMeta::new_readonly(admin.pubkey(), true), AccountMeta::new(s.pubkey(), false)] };
    let r = send(&mut c.w.svm, &[ix.clone()], &admin, &[]);
    ex!(c, "upload after verification started rejected (signature immutable)", &format!("{:?}", custom_err(&r)), "Some(10)");
    let _ = c.verify_all(&admin, &s, 3);
    let r = send(&mut c.w.svm, &[ix], &admin, &[]);
    ex!(c, "upload after verification completed rejected", &format!("{:?}", custom_err(&r)), "Some(10)");
    let vix = c.w.verify_ix(&admin.pubkey(), &s.pubkey(), 3);
    let r = send(&mut c.w.svm, &[vix], &admin, &[]);
    ex!(c, "verify after completion rejected", &format!("{:?}", custom_err(&r)), "Some(10)");
    ex!(c, "execute at state 2 ok", &c.exec(&admin, &s, &[]), "ok");

    // ---- C9: action differs from the one signed ----
    let n = c.nonce();
    let to = Address::new_unique();
    let mut body = vec![2u8]; body.extend_from_slice(to.as_ref()); body.extend_from_slice(&1_000u64.to_le_bytes());
    let a = c.act(NOW + 500, &body); let sg = c.w.sign(n, &a);
    let mut mut_fail = 0; let mut mut_n = 0;
    let mut rng = Rng(99);
    for i in 0..24 {
        let mut a2 = a.clone();
        let pos = if i < 8 { i } else { rng.below(a.len() as u64) as usize };
        a2[pos] ^= 1 << rng.below(8);
        let s = c.new_stage(&admin, &a2); c.upload(&admin, &s, &sg);
        let (d, e) = c.verify_all(&admin, &s, 21);
        let ex = c.exec(&admin, &s, &[AccountMeta::new(to, false)]);
        mut_n += 1; c.cases += 1;
        if d || ex == "ok" { c.bad(format!("action with bit flipped at byte {pos} executed under signature of the original action")); } else if e == "Custom(12)" { mut_fail += 1; }
    }
    println!("  ok  signed-action mutation: {mut_n} mutated actions, {mut_fail} rejected with BadSignature, 0 executed");

    // ---- C8: bit flips / garbage / wrong keys ----
    let n = c.nonce(); let a = c.act(NOW + 500, &Ctx::bump_body()); let sg = c.w.sign(n, &a);
    let mut flips = 0; let mut flip_rej = 0;
    let t8 = Instant::now();
    let mut positions: Vec<usize> = vec![0, 15, 16, 31, 16 + 14 * 13 * 16 - 1, 16 + 14 * 13 * 16, 7856 - 1, 7856 - 16, 7856 - 17, 3000];
    for _ in 0..70 { positions.push(rng.below(7856) as usize); }
    for p in positions {
        let mut s2 = sg.clone(); s2[p] ^= 1 << rng.below(8);
        let s = c.new_stage(&admin, &a); c.upload(&admin, &s, &s2);
        let (d, e) = c.verify_all(&admin, &s, 21);
        let ex = c.exec(&admin, &s, &[]);
        flips += 1; c.cases += 1;
        if d || ex == "ok" { c.bad(format!("signature with bit flipped at byte {p} accepted")); } else if e == "Custom(12)" { flip_rej += 1; }
    }
    println!("  ok  {flips} single-bit-flipped signatures: {flip_rej} rejected BadSignature, 0 accepted ({:?})", t8.elapsed());
    let other_sk = { let mut r = Rng(555); slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(&r.bytes(16), &r.bytes(16), &r.bytes(16)) };
    let msg_ok = c.w.signed_message(n, &a);
    let wrong: Vec<(&str, Vec<u8>)> = vec![
        ("all zeros", vec![0u8; 7856]), ("all 0xff", vec![0xffu8; 7856]), ("random", rng.bytes(7856)),
        ("signature by a different SLH-DSA key", other_sk.try_sign_with_context(&msg_ok, b"QRAFT_AGG_V1", None).unwrap().to_vec()),
        ("signature for nonce+1", c.w.sign(n + 1, &a)), ("signature for nonce-1", c.w.sign(n - 1, &a)),
        ("signature with a different context string", c.w.root.try_sign_with_context(&msg_ok, b"QRAFT_AGG_V2", None).unwrap().to_vec()),
        ("signature over message without domain prefix", c.w.root.try_sign_with_context(&a, b"QRAFT_AGG_V1", None).unwrap().to_vec()),
    ];
    for (name, sgx) in wrong {
        let s = c.new_stage(&admin, &a); c.upload(&admin, &s, &sgx);
        let (d, e) = c.verify_all(&admin, &s, 21); let ex = c.exec(&admin, &s, &[]);
        c.cases += 1;
        if d || ex == "ok" { c.bad(format!("`{name}` accepted")); } else { println!("  ok  {name}: rejected ({e})"); }
    }
    // cross-vault: vault2 = same root pk, different network
    let net2: [u8; 32] = [7u8; 32];
    let v2 = Address::find_program_address(&[b"vault", &c.w.root_pk, &net2], &agg()).0;
    let mut d = vec![2u8]; d.extend_from_slice(&c.w.root_pk); d.extend_from_slice(&net2);
    let r = send(&mut c.w.svm, &[Instruction { program_id: agg(), data: d, accounts: vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(v2, false), AccountMeta::new_readonly(sysp(), false)] }], &admin, &[]);
    assert!(r.is_ok(), "{}", log_of(&r));
    {
        let st = Keypair::new();
        let lam = c.w.svm.minimum_balance_for_rent_exemption(STAGE_BYTES);
        let cr = solana_system_interface::instruction::create_account(&admin.pubkey(), &st.pubkey(), lam, STAGE_BYTES as u64, &agg());
        let init = Instruction { program_id: agg(), data: [vec![3u8], a.clone()].concat(), accounts: vec![AccountMeta::new(admin.pubkey(), true), AccountMeta::new(st.pubkey(), true), AccountMeta::new_readonly(v2, false)] };
        assert!(send(&mut c.w.svm, &[cr, init], &admin, &[&st]).is_ok());
        c.upload(&admin, &st, &sg);
        let mut done = false;
        let mut last = String::new();
        for _ in 0..3 {
            let ix = Instruction { program_id: agg(), data: vec![5, 21], accounts: vec![AccountMeta::new(st.pubkey(), false), AccountMeta::new_readonly(v2, false), AccountMeta::new_readonly(admin.pubkey(), true)] };
            let r = send(&mut c.w.svm, &[ix], &admin, &[]);
            last = format!("{:?}", custom_err(&r));
            if r.is_ok() && log_of(&r).contains("signature verified") { done = true; break; }
            if r.is_err() { break; }
        }
        c.cases += 1;
        if done { c.bad("signature for vault(net A) accepted for vault(net B) of the same root key".into()); } else { println!("  ok  cross-network replay (same root key, other-network vault): rejected {last}"); }
        let st = c.new_stage(&admin, &a); c.upload(&admin, &st, &sg);
        let ix = Instruction { program_id: agg(), data: vec![5, 21], accounts: vec![AccountMeta::new(st.pubkey(), false), AccountMeta::new_readonly(v2, false), AccountMeta::new_readonly(admin.pubkey(), true)] };
        let r = send(&mut c.w.svm, &[ix], &admin, &[]);
        c.cases += 1;
        if r.is_ok() { c.bad("verify of a stage with a different vault account succeeded".into()); } else { println!("  ok  stage/vault mismatch at verify rejected {:?}", custom_err(&r)); }
    }

    // ---- C12: real actions: WithdrawSol / WithdrawToken / Close / Revoke and arithmetic edges ----
    let dest = Address::new_unique();
    let ws = |c: &mut Ctx, amount: u64, to_in_action: Address, to_acc: Address, dl: i64| -> String {
        let mut b = vec![2u8]; b.extend_from_slice(to_in_action.as_ref()); b.extend_from_slice(&amount.to_le_bytes());
        let nn = c.nonce(); let a = c.act(dl, &b); let sg = c.w.sign(nn, &a);
        let admin = c.w.admin.insecure_clone();
        let s = c.new_stage(&admin, &a); c.upload(&admin, &s, &sg);
        let (d, e) = c.verify_all(&admin, &s, 21); assert!(d, "{e}");
        c.exec(&admin, &s, &[AccountMeta::new(to_acc, false)])
    };
    let keep = c.w.svm.minimum_balance_for_rent_exemption(VAULT_BYTES);
    let spendable = c.w.svm.get_balance(&c.w.vault).unwrap() - keep;
    ex!(c, "WithdrawSol u64::MAX rejected (no overflow/panic)", &ws(&mut c, u64::MAX, dest, dest, NOW + 9), "InstructionError(1, InsufficientFunds)");
    ex!(c, "WithdrawSol spendable+1 rejected", &ws(&mut c, spendable + 1, dest, dest, NOW + 9), "InstructionError(1, InsufficientFunds)");
    ex!(c, "WithdrawSol destination account != signed destination rejected", &ws(&mut c, 1, dest, mallory.pubkey(), NOW + 9), "Custom(2)");
    let mb = c.w.svm.get_balance(&mallory.pubkey()).unwrap();
    ex!(c, "mallory balance unchanged after redirect attempt", &format!("{}", c.w.svm.get_balance(&mallory.pubkey()).unwrap() == mb), "true");
    ex!(c, "WithdrawSol exactly spendable ok", &ws(&mut c, spendable, dest, dest, NOW + 9), "ok");
    ex!(c, "vault left exactly at rent minimum", &format!("{}", c.w.svm.get_balance(&c.w.vault).unwrap()), &format!("{keep}"));
    ex!(c, "destination received exactly spendable", &format!("{}", c.w.svm.get_balance(&dest).unwrap()), &format!("{spendable}"));
    ex!(c, "WithdrawSol 1 lamport more rejected", &ws(&mut c, 1, dest, dest, NOW + 9), "InstructionError(1, InsufficientFunds)");
    let tdst = Address::new_unique();
    put(&mut c.w.svm, tdst, 2_039_280, tok_acc(&c.w.m_in, &dest, 0), tokp());
    let wt = |c: &mut Ctx, src_in_action: Address, dst_in_action: Address, src_acc: Address, dst_acc: Address, amount: u64| -> String {
        let mut b = vec![3u8]; b.extend_from_slice(src_in_action.as_ref()); b.extend_from_slice(dst_in_action.as_ref()); b.extend_from_slice(&amount.to_le_bytes());
        let nn = c.nonce(); let a = c.act(NOW + 9, &b); let sg = c.w.sign(nn, &a);
        let admin = c.w.admin.insecure_clone();
        let s = c.new_stage(&admin, &a); c.upload(&admin, &s, &sg);
        let (d, e) = c.verify_all(&admin, &s, 21); assert!(d, "{e}");
        let m_in = c.w.m_in;
        c.exec(&admin, &s, &[AccountMeta::new(src_acc, false), AccountMeta::new_readonly(m_in, false), AccountMeta::new(dst_acc, false), AccountMeta::new_readonly(tokp(), false)])
    };
    let (t_in, att_in, t_in2) = (c.w.t_in, c.w.att_in, c.w.t_in2);
    ex!(c, "WithdrawToken to a different account than signed rejected", &wt(&mut c, t_in, tdst, t_in, att_in, 1), "Custom(2)");
    ex!(c, "WithdrawToken from a different vault account than signed rejected", &wt(&mut c, t_in, tdst, t_in2, tdst, 1), "Custom(2)");
    ex!(c, "WithdrawToken of non-vault account rejected", &wt(&mut c, att_in, tdst, att_in, tdst, 0), "Custom(9)");
    let bal = tok_amount(&c.w.svm, &t_in);
    ex!(c, "WithdrawToken more than balance rejected (token program InsufficientFunds)", &wt(&mut c, t_in, tdst, t_in, tdst, bal + 1), "Custom(1)");
    ex!(c, "WithdrawToken valid", &wt(&mut c, t_in, tdst, t_in, tdst, 12345), "ok");
    ex!(c, "token destination credited exactly", &format!("{}", tok_amount(&c.w.svm, &tdst)), "12345");
    let got = { let mut b = vec![4u8]; b.extend_from_slice(t_in.as_ref()); b.extend_from_slice(dest.as_ref()); let nn = c.nonce(); let a = c.act(NOW + 9, &b); let sg = c.w.sign(nn, &a); let s = c.new_stage(&admin, &a); c.upload(&admin, &s, &sg); let (d, _) = c.verify_all(&admin, &s, 21); assert!(d); c.exec(&admin, &s, &[AccountMeta::new(t_in, false), AccountMeta::new(dest, false), AccountMeta::new_readonly(tokp(), false)]) };
    ex!(c, "close of non-empty token account rejected by token program", &got, "Custom(11)");
    let sess = c.w.session.pubkey();
    let mk = |c: &Ctx, expiry: i64, pools: &[Address], budgets: &[(Address, u64)], pairs: &[(Address, Address, u64, u64)]| c.w.session_action(&sess, expiry, pools, budgets, pairs);
    let (mi, mo) = (c.w.m_in, c.w.m_out);
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("SetSession expiry == now", mk(&c, NOW, &[jup()], &[(mi, 1)], &[(mi, mo, 1, 1)]), "Custom(5)"),
        ("SetSession expiry now+7d+1", mk(&c, NOW + 7 * 86400 + 1, &[jup()], &[(mi, 1)], &[(mi, mo, 1, 1)]), "Custom(5)"),
        ("SetSession expiry now+7d", mk(&c, NOW + 7 * 86400, &[jup()], &[(mi, u64::MAX)], &[(mi, mo, u64::MAX, u64::MAX)]), "ok"),
        ("SetSession zero floor numerator", mk(&c, NOW + 100, &[jup()], &[(mi, 1)], &[(mi, mo, 0, 1)]), "Custom(2)"),
        ("SetSession zero floor denominator", mk(&c, NOW + 100, &[jup()], &[(mi, 1)], &[(mi, mo, 1, 0)]), "Custom(2)"),
        ("SetSession 9 pools", mk(&c, NOW + 100, &vec![jup(); 9], &[(mi, 1)], &[(mi, mo, 1, 1)]), "Custom(2)"),
        ("SetSession 5 budgets", mk(&c, NOW + 100, &[jup()], &vec![(mi, 1); 5], &[(mi, mo, 1, 1)]), "Custom(2)"),
        ("SetSession 9 pairs", mk(&c, NOW + 100, &[jup()], &[(mi, 1)], &vec![(mi, mo, 1, 1); 9]), "Custom(2)"),
        ("SetSession trailing byte", { let mut v = mk(&c, NOW + 100, &[jup()], &[(mi, 1)], &[(mi, mo, 1, 1)]); v.push(0); v }, "Custom(2)"),
        ("SetSession truncated", { let mut v = mk(&c, NOW + 100, &[jup()], &[(mi, 1)], &[(mi, mo, 1, 1)]); v.pop(); v }, "Custom(2)"),
        ("SetSession negative expiry", mk(&c, i64::MIN, &[jup()], &[(mi, 1)], &[(mi, mo, 1, 1)]), "Custom(5)"),
        ("Unknown action tag 9", vec![9u8, 1, 2, 3], "Custom(2)"),
        ("Revoke with trailing byte", vec![1u8, 0], "Custom(2)"),
        ("Revoke", vec![1u8], "ok"),
    ];
    for (name, body, want) in cases {
        let nn = c.nonce(); let a = c.act(NOW + 9, &body); let sg = c.w.sign(nn, &a);
        let s = c.new_stage(&admin, &a); c.upload(&admin, &s, &sg);
        let (d, e) = c.verify_all(&admin, &s, 21); assert!(d, "{e}");
        let got = c.exec(&admin, &s, &[]);
        ex!(c, name, &got, want);
        if name == "Revoke" { let v = c.w.svm.get_account(&c.w.vault).unwrap(); ex!(c, "after Revoke session+budgets zeroed", &format!("{}", v.data[81..].iter().all(|b| *b == 0)), "true"); }
    }

    let avg = if c.cu_phase.is_empty() { 0 } else { c.cu_phase.iter().sum::<u64>() / c.cu_phase.len() as u64 };
    println!("PROPERTY c: {} staged-action checks, violations {}; avg CU per verify phase ~{avg}; total time {:?}", c.cases, c.viol.len(), t0.elapsed());
    assert!(c.viol.is_empty());
}
