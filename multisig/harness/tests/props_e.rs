use harness::*;
use solana_sdk::{
    instruction::AccountMeta, pubkey::Pubkey, signature::Keypair, signer::Signer, system_instruction, system_program,
};

const DAY30: u64 = 30 * 86_400;

#[test]
fn prop_e_edges() {
    let mut rep = Rep::new("e");
    let (svm, payer, prog) = Env::base();
    let sks: Vec<_> = (0..6).map(|i| keygen(9, i)).collect();
    let pks: Vec<[u8; 32]> = sks.iter().map(pk_of).collect();
    let mut e = Env { svm, payer, prog, create_key: [0; 32], gov: Pubkey::default(), auth: Pubkey::default(), set: 9, sks, pks: pks.clone() };
    let k = |n: usize| pks[..n].concat();
    let mut ck = 10u8;
    let mut mk = |e: &mut Env, thr: u8, n: u8, tl: u64, keys: Vec<u8>| -> R {
        ck += 1;
        e.create(&[ck; 32], thr, n, tl, &keys)
    };
    rep.reject("create n=0", mk(&mut e, 1, 0, 0, vec![]));
    rep.reject("create threshold=0", mk(&mut e, 0, 3, 0, k(3)));
    rep.reject("create threshold>n (3 of 2)", mk(&mut e, 3, 2, 0, k(2)));
    rep.reject("create threshold=255", mk(&mut e, 255, 3, 0, k(3)));
    rep.reject("create n=6 (keys supplied)", mk(&mut e, 3, 6, 0, k(6)));
    rep.reject("create n=255", mk(&mut e, 1, 255, 0, k(5)));
    rep.reject("create n=3 but 2 keys", mk(&mut e, 1, 3, 0, k(2)));
    rep.reject("create n=2 but 3 keys", mk(&mut e, 1, 2, 0, k(3)));
    rep.reject("create n=3 key bytes truncated by 1", mk(&mut e, 1, 3, 0, k(3)[..95].to_vec()));
    rep.reject("create n=2 trailing 1 byte", mk(&mut e, 1, 2, 0, { let mut v = k(2); v.push(0); v }));
    rep.reject("create duplicate keys (0,1,0)", mk(&mut e, 2, 3, 0, [k(2), pks[0].to_vec()].concat()));
    rep.reject("create duplicate adjacent keys", mk(&mut e, 2, 2, 0, [pks[0], pks[0]].concat()));
    rep.reject("create 5 keys with last==first", mk(&mut e, 2, 5, 0, [k(4), pks[0].to_vec()].concat()));
    rep.reject("create timelock 30d+1", mk(&mut e, 1, 3, DAY30 + 1, k(3)));
    rep.reject("create timelock u64::MAX", mk(&mut e, 1, 3, u64::MAX, k(3)));
    rep.accept("create timelock exactly 30d", mk(&mut e, 1, 3, DAY30, k(3)));
    rep.accept("create n=5 thr=5", mk(&mut e, 5, 5, 0, k(5)));
    rep.accept("create n=1 thr=1", mk(&mut e, 1, 1, 0, k(1)));
    rep.accept("create all-zero key (not rejected by design?)", mk(&mut e, 1, 1, 0, vec![0u8; 32]));
    // short data
    let ix = {
        let mut i = e.create_ix(&[99; 32], 1, 1, 0, &k(1));
        i.data.truncate(41);
        i
    };
    rep.reject("create data < 42 bytes", e.tx(vec![ix], &[]));
    let ix = solana_sdk::instruction::Instruction::new_with_bytes(e.prog, &[0], vec![]);
    rep.reject("create with no accounts / no data", e.tx(vec![ix], &[]));
    // duplicate create
    rep.reject("create same create_key twice", e.create(&[27; 32], 5, 5, 0, &k(5)));
    // wrong gov address
    let mut ix = e.create_ix(&[77; 32], 1, 3, 0, &k(3));
    ix.accounts[1].pubkey = Pubkey::new_unique();
    rep.reject("create with wrong gov address", e.tx(vec![ix], &[]));
    let mut ix = e.create_ix(&[78; 32], 1, 3, 0, &k(3));
    ix.accounts[0].is_signer = false;
    let _ = ix;
    let mut ix = e.create_ix(&[78; 32], 1, 3, 0, &k(3));
    ix.accounts[2].pubkey = Pubkey::new_unique();
    rep.reject("create with fake system program", e.tx(vec![ix], &[]));
    // pre-funded gov PDA
    let g = Pubkey::find_program_address(&[b"gov", &[55u8; 32]], &e.prog).0;
    let pay = e.payer.pubkey();
    let t = system_instruction::transfer(&pay, &g, 5_000);
    e.tx(vec![t], &[]).unwrap();
    rep.accept("create on pre-funded gov PDA (grief resistance)", e.create(&[55; 32], 1, 3, 0, &k(3)));
    // pre-allocated by someone else? PDA can't be signed by others. Pre-created proposal PDA funding:
    let gov = Pubkey::find_program_address(&[b"gov", &[27u8; 32]], &e.prog).0; // (11 = 30d), 12 = n5 thr5 gov
    let id = e.next_id(&gov);
    let pk = e.prop_key(&gov, id);
    let t = system_instruction::transfer(&pay, &pk, 1);
    e.tx(vec![t], &[]).unwrap();
    rep.accept("propose on pre-funded prop PDA", e.propose_on(gov, &act_setauth(&Pubkey::new_unique(), &Pubkey::new_unique())).map(|_| Default::default()));

    // ---- propose edges (gov 12: n=5 thr=5)
    let a = |v: Vec<u8>| v;
    let p = |e: &mut Env, d: Vec<u8>| -> R { e.propose_on(gov, &d).map(|_| Default::default()) };
    let pkk = Pubkey::new_unique();
    rep.reject("propose empty action", p(&mut e, vec![]));
    rep.reject("propose kind 4", p(&mut e, a(vec![4; 97])));
    rep.reject("propose kind 255", p(&mut e, a(vec![255; 65])));
    for (kind, ok_len) in [(0u8, 97usize), (1, 65), (3, 9)] {
        for l in [1usize, ok_len - 1, ok_len + 1, 176, 177, 255, 300, 1000] {
            let mut v = vec![kind; l];
            v[0] = kind;
            rep.reject(&format!("propose kind {kind} len {l} (valid is {ok_len})"), p(&mut e, v));
        }
    }
    let _ = pkk;
    let cfg = |thr: u8, n: u8, tl: u64, keys: &[u8]| -> Vec<u8> {
        let mut v = vec![2u8, thr, n];
        v.extend_from_slice(&tl.to_le_bytes());
        v.extend_from_slice(keys);
        v
    };
    rep.reject("SetConfig n=0", p(&mut e, cfg(1, 0, 0, &[])));
    rep.reject("SetConfig thr=0", p(&mut e, cfg(0, 2, 0, &k(2))));
    rep.reject("SetConfig thr>n", p(&mut e, cfg(3, 2, 0, &k(2))));
    rep.reject("SetConfig n=6", p(&mut e, cfg(1, 6, 0, &k(6))));
    rep.reject("SetConfig dup keys", p(&mut e, cfg(1, 2, 0, &[pks[0], pks[0]].concat())));
    rep.reject("SetConfig key bytes short", p(&mut e, cfg(1, 3, 0, &k(2))));
    rep.reject("SetConfig key bytes long", p(&mut e, cfg(1, 2, 0, &k(3))));
    rep.reject("SetConfig timelock 30d+1", p(&mut e, cfg(1, 2, DAY30 + 1, &k(2))));
    rep.reject("SetConfig len 10 (too short)", p(&mut e, vec![2u8; 10]));
    rep.reject("SetConfig 176+1 bytes", p(&mut e, { let mut v = cfg(1, 5, 0, &k(5)); v.resize(177, 0); v }));
    rep.reject("SetConfig n=5 with 5 keys + 5 trailing bytes", p(&mut e, { let mut v = cfg(1, 5, 0, &k(5)); v.resize(176, 0); v }));
    rep.accept("SetConfig n=5 thr=5 tl=30d", p(&mut e, cfg(5, 5, DAY30, &k(5))));
    rep.accept("SetConfig n=1 thr=1", p(&mut e, cfg(1, 1, 0, &k(1))));
    // propose address / account games
    let id = e.next_id(&gov);
    let ix = e.propose_ix(&gov, &e.prop_key(&gov, id + 1), &act_setauth(&Pubkey::new_unique(), &Pubkey::new_unique()));
    rep.reject("propose at wrong id PDA (id+1)", e.tx(vec![ix], &[]));
    let ix = e.propose_ix(&gov, &e.prop_key(&gov, id.wrapping_sub(1)), &act_setauth(&Pubkey::new_unique(), &Pubkey::new_unique()));
    rep.reject("propose at already existing id PDA", e.tx(vec![ix], &[]));
    let ix = e.propose_ix(&gov, &Pubkey::new_unique(), &act_setauth(&Pubkey::new_unique(), &Pubkey::new_unique()));
    rep.reject("propose at random address", e.tx(vec![ix], &[]));
    let mut ix = e.propose_ix(&gov, &e.prop_key(&gov, id), &act_setauth(&Pubkey::new_unique(), &Pubkey::new_unique()));
    ix.accounts[0].is_signer = false;
    ix.accounts[0].pubkey = Keypair::new().pubkey();
    rep.reject("propose with unsigned payer", e.tx(vec![ix], &[]));
    let mut ix = e.propose_ix(&gov, &e.prop_key(&gov, id), &act_setauth(&Pubkey::new_unique(), &Pubkey::new_unique()));
    ix.accounts[1].is_writable = false;
    rep.reject("propose with read-only gov", e.tx(vec![ix], &[]));
    let _ = (AccountMeta::new(gov, false), system_program::ID);
    // stage size edges
    let up = Keypair::new();
    e.svm.airdrop(&up.pubkey(), 10_000_000).unwrap();
    let prop = e.prop_key(&gov, 0);
    let st = Keypair::new();
    for (label, sz) in [("STAGE_BYTES-1", STAGE_BYTES - 1), ("STAGE_BYTES+1", STAGE_BYTES + 1), ("0", 0)] {
        let st = Keypair::new();
        let c = system_instruction::create_account(&e.payer.pubkey(), &st.pubkey(), e.svm.minimum_balance_for_rent_exemption(sz), sz as u64, &e.prog);
        let i = e.init_stage_ix(&up.pubkey(), &st.pubkey(), &prop, 0);
        rep.reject(&format!("init_stage with size {label}"), e.tx(vec![c, i], &[&st, &up]));
    }
    // underfunded (not rent-exempt) stage
    let c = system_instruction::create_account(&e.payer.pubkey(), &st.pubkey(), 1_000_000, STAGE_BYTES as u64, &e.prog);
    let i = e.init_stage_ix(&up.pubkey(), &st.pubkey(), &prop, 0);
    rep.reject("init_stage not rent-exempt", e.tx(vec![c, i], &[&st, &up]));
    // init_stage with a non-proposal 'prop' account
    let st2 = Keypair::new();
    let c = system_instruction::create_account(&e.payer.pubkey(), &st2.pubkey(), e.svm.minimum_balance_for_rent_exemption(STAGE_BYTES), STAGE_BYTES as u64, &e.prog);
    let i = e.init_stage_ix(&up.pubkey(), &st2.pubkey(), &gov, 0);
    rep.reject("init_stage with gov account as prop", e.tx(vec![c, i], &[&st2, &up]));
    // unknown opcode
    for op in [9u8, 10, 100, 255] {
        let ix = solana_sdk::instruction::Instruction::new_with_bytes(e.prog, &[op], vec![]);
        rep.reject(&format!("unknown opcode {op}"), e.tx(vec![ix], &[]));
    }
    let ix = solana_sdk::instruction::Instruction::new_with_bytes(e.prog, &[], vec![]);
    rep.reject("empty instruction data", e.tx(vec![ix], &[]));
    rep.done();
}
