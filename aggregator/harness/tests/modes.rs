//! Deterministic table: every hostile mock_venue mode through a valid, root-authorised route.
use harness::*;
use solana_instruction::AccountMeta;
use solana_signer::Signer;
#[test]
fn hostile_modes_table() {
    let mut w = World::new(5);
    w.patch_vault(NOW + 1000, &[jup()], 1_000_000_000_000, 1, 2);
    let base_keys = vec![w.vault, w.t_in, w.t_out, w.t_x, w.t_in2, w.fee_to, w.pin, w.pout, w.att_in, w.att_out, w.config];
    let base = snap(&w.svm, &base_keys);
    let sess = w.session.insecure_clone();
    let amount_in = 1_000_000u64;
    let fee = (amount_in * 10 + 9_999) / 10_000;
    for (label, extra9) in [("acc9=filler", w.t_x), ("acc9=agg-program", agg()), ("acc9=token-program", tokp())] {
        for mode in 0u8..=5 {
            restore(&mut w.svm, &base_keys, &base);
            let mut a: Vec<AccountMeta> = vec![AccountMeta::new_readonly(tokp(), false), AccountMeta::new(w.vault, false), AccountMeta::new(w.t_in, false), AccountMeta::new(w.t_out, false), AccountMeta::new(w.pin, false), AccountMeta::new(w.pout, false), AccountMeta::new_readonly(w.pda, false)];
            if mode >= 4 {
                a.push(AccountMeta::new_readonly(w.att_in, false)); a.push(AccountMeta::new_readonly(w.att_out, false));
                a.push(if extra9 == agg() || extra9 == tokp() { AccountMeta::new_readonly(extra9, false) } else { AccountMeta::new(extra9, false) });
            }
            let ix = w.route_ix(&sess.pubkey(), amount_in, 600_000, &a, &hd(mode, amount_in - fee, 700_000));
            let before = (tok_amount(&w.svm, &w.t_in), tok_amount(&w.svm, &w.t_out), tok_amount(&w.svm, &w.t_x));
            let r = send(&mut w.svm, &[ix], &sess, &[]);
            let logs = log_of(&r);
            let key: Vec<&str> = logs.lines().filter(|l| l.contains("failed") || l.contains("panicked") || l.contains("route hops") || l.contains("Error") || l.contains("custom")).collect();
            println!("TABLE [{label}] mode {mode}: ok={} d_in={} d_out={} d_x={} err={:?} :: {}", r.is_ok(),
                tok_amount(&w.svm, &w.t_in) as i128 - before.0 as i128, tok_amount(&w.svm, &w.t_out) as i128 - before.1 as i128, tok_amount(&w.svm, &w.t_x) as i128 - before.2 as i128,
                r.as_ref().err().map(|e| format!("{:?}", e.err)), key.join(" | ").chars().take(260).collect::<String>());
        }
    }
}
