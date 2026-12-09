//! Harness for fuzzing the QRAFT PQ Aggregator SBF binary with LiteSVM.
use litesvm::types::TransactionResult;
use litesvm::LiteSVM;
use slh_dsa::{Sha2_128s, SigningKey};
use solana_account::Account;
pub use solana_address::Address;
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;

pub fn addr(s: &str) -> Address { s.parse().unwrap() }
pub fn agg() -> Address { addr("ABuxTFJyNHCoH9cAvGRhz1PJWwAPQKVF4HZ41EtAAkbg") }
pub fn cpamm() -> Address { addr("cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG") }
pub fn dlmm() -> Address { addr("LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo") }
pub fn jup() -> Address { addr("JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4") }
pub fn tokp() -> Address { addr("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA") }
pub fn sysp() -> Address { solana_sdk_ids::system_program::ID }
pub fn loader_up() -> Address { solana_sdk_ids::bpf_loader_upgradeable::ID }
pub const NOW: i64 = 1_800_000_000;
pub const STAGE_BYTES: usize = 1689 + 7856;
pub const VAULT_BYTES: usize = 8 + 32 + 32 + 8 + 1 + 32 + 8 + 1 + 8 * 32 + 1 + 4 * 40 + 1 + 8 * 80;
pub const CONFIG_BYTES: usize = 8 + 32 + 32 + 2 + 2 + 1 + 1 + 4 * 32;
pub const JUP_ROUTE: [u8; 8] = [229, 23, 203, 151, 122, 227, 173, 42];

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 { if n == 0 { 0 } else { self.next() % n } }
    pub fn rb(&mut self, max: u64) -> Vec<u8> { let n = self.below(max) as usize; self.bytes(n) }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> { (0..n).map(|_| self.next() as u8).collect() }
    pub fn pick<T: Clone>(&mut self, v: &[T]) -> T { v[self.below(v.len() as u64) as usize].clone() }
    pub fn interesting_u64(&mut self) -> u64 {
        match self.below(10) {
            0 => 0, 1 => 1, 2 => u64::MAX, 3 => u64::MAX - 1, 4 => 1 << 63, 5 => 10_000, 6 => 9_999,
            7 => self.below(1_000_000), 8 => u32::MAX as u64, _ => self.next(),
        }
    }
}

pub fn tok_acc(mint: &Address, owner: &Address, amount: u64) -> Vec<u8> {
    let mut d = vec![0u8; 165];
    d[0..32].copy_from_slice(mint.as_ref());
    d[32..64].copy_from_slice(owner.as_ref());
    d[64..72].copy_from_slice(&amount.to_le_bytes());
    d[108] = 1;
    d
}
pub fn mint_acc(decimals: u8) -> Vec<u8> {
    let mut d = vec![0u8; 82];
    d[44] = decimals;
    d[45] = 1;
    d
}
pub fn tok_amount(svm: &LiteSVM, a: &Address) -> u64 {
    u64::from_le_bytes(svm.get_account(a).unwrap().data[64..72].try_into().unwrap())
}
pub fn put(svm: &mut LiteSVM, a: Address, lamports: u64, data: Vec<u8>, owner: Address) {
    svm.set_account(a, Account { lamports, data, owner, executable: false, rent_epoch: 0 }).unwrap();
}

pub fn cu_ix(units: u32) -> Instruction {
    let mut d = vec![2u8];
    d.extend_from_slice(&units.to_le_bytes());
    Instruction { program_id: solana_sdk_ids::compute_budget::ID, accounts: vec![], data: d }
}
pub fn send(svm: &mut LiteSVM, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> TransactionResult {
    let mut all = vec![cu_ix(1_400_000)];
    all.extend_from_slice(ixs);
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra);
    let tx = Transaction::new(&signers, Message::new(&all, Some(&payer.pubkey())), svm.latest_blockhash());
    svm.send_transaction(tx)
}
pub fn log_of(r: &TransactionResult) -> String {
    match r { Ok(m) => m.logs.join("\n"), Err(e) => format!("{:?}\n{}", e.err, e.meta.logs.join("\n")) }
}
pub fn custom_err(r: &TransactionResult) -> Option<u32> {
    use solana_transaction::TransactionError as T;
    match r {
        Err(e) => match &e.err { T::InstructionError(_, solana_instruction::error::InstructionError::Custom(c)) => Some(*c), _ => None },
        _ => None,
    }
}

pub struct World {
    pub svm: LiteSVM,
    pub admin: Keypair,
    pub attacker: Keypair,
    pub treasury: Address,
    pub session: Keypair,
    pub root: SigningKey<Sha2_128s>,
    pub root_pk: [u8; 32],
    pub net: [u8; 32],
    pub vault: Address,
    pub config: Address,
    pub m_in: Address,
    pub m_out: Address,
    pub m_x: Address,
    pub t_in: Address,
    pub t_out: Address,
    pub t_x: Address,   // vault token account, third mint
    pub t_in2: Address, // second vault account of input mint
    pub fee_to: Address,
    pub pda: Address,
    pub pin: Address,
    pub pout: Address,
    pub att_in: Address,
    pub att_out: Address,
    pub rng: Rng,
}
pub fn stage_pk(w: &World) -> Address { Address::find_program_address(&[b"vault", &w.root_pk, &w.net], &agg()).0 }

pub fn new_svm() -> LiteSVM {
    let mut svm = LiteSVM::new().with_transaction_history(0);
    svm.add_program_from_file(agg(), "../qraft_pq_agg.so").unwrap();
    svm.add_program_from_file(cpamm(), "../cpamm.so").unwrap();
    svm.add_program_from_file(dlmm(), "../dlmm.so").unwrap();
    svm.add_program_from_file(jup(), "../mock_venue.so").unwrap();
    let mut c = svm.get_sysvar::<Clock>();
    c.unix_timestamp = NOW;
    svm.set_sysvar(&c);
    svm
}

pub fn set_clock(svm: &mut LiteSVM, ts: i64) {
    let mut c = svm.get_sysvar::<Clock>();
    c.unix_timestamp = ts;
    svm.set_sysvar(&c);
}

impl World {
    pub fn new(seed: u64) -> World {
        let mut rng = Rng(seed);
        let mut svm = new_svm();
        let admin = Keypair::new();
        let attacker = Keypair::new();
        let session = Keypair::new();
        svm.airdrop(&admin.pubkey(), 100_000_000_000).unwrap();
        svm.airdrop(&attacker.pubkey(), 100_000_000_000).unwrap();
        svm.airdrop(&session.pubkey(), 1_000_000_000).unwrap();
        let treasury = Address::new_unique();
        // deterministic SLH-DSA key
        let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(&rng.bytes(16), &rng.bytes(16), &rng.bytes(16));
        let root_pk: [u8; 32] = sk.as_ref().to_vec().try_into().unwrap();
        let net: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let (m_in, m_out, m_x) = (Address::new_unique(), Address::new_unique(), Address::new_unique());
        for m in [m_in, m_out, m_x] { put(&mut svm, m, 1_500_000, mint_acc(6), tokp()); }
        // ProgramData with the admin as upgrade authority
        let pdata = Address::find_program_address(&[agg().as_ref()], &loader_up()).0;
        let mut pd = vec![0u8; 45];
        pd[0] = 3;
        pd[12] = 1;
        pd[13..45].copy_from_slice(admin.pubkey().as_ref());
        put(&mut svm, pdata, 10_000_000, pd, loader_up());
        let config = Address::find_program_address(&[b"config"], &agg()).0;
        let mut d = vec![0u8];
        d.extend_from_slice(treasury.as_ref());
        d.extend_from_slice(&10u16.to_le_bytes());
        d.extend_from_slice(&50u16.to_le_bytes());
        d.push(0);
        d.push(2);
        d.extend_from_slice(m_in.as_ref());
        d.extend_from_slice(m_out.as_ref());
        let ix = Instruction { program_id: agg(), data: d, accounts: vec![
            AccountMeta::new(admin.pubkey(), true), AccountMeta::new(config, false), AccountMeta::new_readonly(sysp(), false), AccountMeta::new_readonly(pdata, false)] };
        let r = send(&mut svm, &[ix], &admin, &[]);
        assert!(r.is_ok(), "init_config failed: {}", log_of(&r));
        let vault = Address::find_program_address(&[b"vault", &root_pk, &net], &agg()).0;
        let mut d = vec![2u8];
        d.extend_from_slice(&root_pk);
        d.extend_from_slice(&net);
        let ix = Instruction { program_id: agg(), data: d, accounts: vec![
            AccountMeta::new(attacker.pubkey(), true), AccountMeta::new(vault, false), AccountMeta::new_readonly(sysp(), false)] };
        let r = send(&mut svm, &[ix], &attacker, &[]);
        assert!(r.is_ok(), "create_vault failed: {}", log_of(&r));
        let mk = |svm: &mut LiteSVM, m: &Address, owner: &Address, amt: u64| {
            let a = Address::new_unique();
            put(svm, a, 2_039_280, tok_acc(m, owner, amt), tokp());
            a
        };
        let t_in = mk(&mut svm, &m_in, &vault, 1_000_000_000_000);
        let t_out = mk(&mut svm, &m_out, &vault, 5_000_000);
        let t_x = mk(&mut svm, &m_x, &vault, 777_000_000);
        let t_in2 = mk(&mut svm, &m_in, &vault, 123_456_789);
        let fee_to = mk(&mut svm, &m_in, &treasury, 0);
        // vault SOL
        let mut va = svm.get_account(&vault).unwrap();
        va.lamports += 5_000_000_000;
        svm.set_account(vault, va).unwrap();
        let pda = Address::find_program_address(&[b"auth"], &jup()).0;
        let pin = mk(&mut svm, &m_in, &pda, 0);
        let pout = mk(&mut svm, &m_out, &pda, 1u64 << 62);
        let att_in = mk(&mut svm, &m_in, &attacker.pubkey(), 0);
        let att_out = mk(&mut svm, &m_out, &attacker.pubkey(), 0);
        let mut w = World { svm, admin, attacker, treasury, session, root: sk, root_pk, net, vault, config, m_in, m_out, m_x, t_in, t_out, t_x, t_in2, fee_to, pda, pin, pout, att_in, att_out, rng };
        w.set_session(1_000_000_000_000, 1, 2, NOW + 86_400, &[jup()]);
        w
    }

    pub fn vault_nonce(&self) -> u64 { u64::from_le_bytes(self.svm.get_account(&self.vault).unwrap().data[72..80].try_into().unwrap()) }

    pub fn session_action(&self, key: &Address, expiry: i64, pools: &[Address], budgets: &[(Address, u64)], pairs: &[(Address, Address, u64, u64)]) -> Vec<u8> {
        let mut a = vec![0u8];
        a.extend_from_slice(key.as_ref());
        a.extend_from_slice(&expiry.to_le_bytes());
        a.push(pools.len() as u8);
        for p in pools { a.extend_from_slice(p.as_ref()); }
        a.push(budgets.len() as u8);
        for (m, n) in budgets { a.extend_from_slice(m.as_ref()); a.extend_from_slice(&n.to_le_bytes()); }
        a.push(pairs.len() as u8);
        for (i, o, n, d) in pairs { a.extend_from_slice(i.as_ref()); a.extend_from_slice(o.as_ref()); a.extend_from_slice(&n.to_le_bytes()); a.extend_from_slice(&d.to_le_bytes()); }
        a
    }
    /// Real root-signed SetSession: budget for m_in, floor num/den for m_in -> m_out.
    pub fn set_session(&mut self, budget: u64, num: u64, den: u64, expiry: i64, pools: &[Address]) {
        let body = self.session_action(&self.session.pubkey(), expiry, pools, &[(self.m_in, budget)], &[(self.m_in, self.m_out, num, den)]);
        let r = self.run_action(NOW + 3600, &body, &[], None);
        assert!(r.is_ok(), "SetSession failed: {}", log_of(&r));
    }
    pub fn signed_message(&self, nonce: u64, action_with_deadline: &[u8]) -> Vec<u8> {
        let mut m = b"QRAFT_PQ_AGG_V1".to_vec();
        m.extend_from_slice(agg().as_ref());
        m.extend_from_slice(self.vault.as_ref());
        m.extend_from_slice(&self.net);
        m.extend_from_slice(&nonce.to_le_bytes());
        m.extend_from_slice(action_with_deadline);
        m
    }
    pub fn sign(&self, nonce: u64, action_with_deadline: &[u8]) -> Vec<u8> {
        let m = self.signed_message(nonce, action_with_deadline);
        self.root.try_sign_with_context(&m, b"QRAFT_AGG_V1", None).unwrap().to_vec()
    }
    /// Full staged flow with the real signature. `body` excludes the deadline.
    pub fn run_action(&mut self, deadline: i64, body: &[u8], extra: &[AccountMeta], payer_kp: Option<&Keypair>) -> TransactionResult {
        let mut act = deadline.to_le_bytes().to_vec();
        act.extend_from_slice(body);
        let sig = self.sign(self.vault_nonce(), &act);
        self.run_staged(&act, &sig, extra, payer_kp)
    }
    pub fn create_stage_ix(&self, payer: &Keypair, stage: &Keypair, action: &[u8]) -> Vec<Instruction> {
        let lam = self.svm.minimum_balance_for_rent_exemption(STAGE_BYTES);
        let c = solana_system_interface::instruction::create_account(&payer.pubkey(), &stage.pubkey(), lam, STAGE_BYTES as u64, &agg());
        let init = Instruction { program_id: agg(), data: [vec![3u8], action.to_vec()].concat(), accounts: vec![
            AccountMeta::new(payer.pubkey(), true), AccountMeta::new(stage.pubkey(), true), AccountMeta::new_readonly(self.vault, false)] };
        vec![c, init]
    }
    pub fn upload_ixs(&self, payer: &Address, stage: &Address, sig: &[u8]) -> Vec<Instruction> {
        sig.chunks(960).enumerate().map(|(i, ch)| {
            let mut d = vec![4u8];
            d.extend_from_slice(&((i * 960) as u32).to_le_bytes());
            d.extend_from_slice(ch);
            Instruction { program_id: agg(), data: d, accounts: vec![AccountMeta::new_readonly(*payer, true), AccountMeta::new(*stage, false)] }
        }).collect()
    }
    pub fn verify_ix(&self, payer: &Address, stage: &Address, count: u8) -> Instruction {
        Instruction { program_id: agg(), data: vec![5u8, count], accounts: vec![
            AccountMeta::new(*stage, false), AccountMeta::new_readonly(self.vault, false), AccountMeta::new_readonly(*payer, true)] }
    }
    pub fn execute_ix(&self, payer: &Address, stage: &Address, extra: &[AccountMeta]) -> Instruction {
        let mut accs = vec![AccountMeta::new(*stage, false), AccountMeta::new(self.vault, false), AccountMeta::new(*payer, true)];
        accs.extend_from_slice(extra);
        Instruction { program_id: agg(), data: vec![6u8], accounts: accs }
    }
    pub fn close_ix(&self, payer: &Address, stage: &Address) -> Instruction {
        Instruction { program_id: agg(), data: vec![7u8], accounts: vec![AccountMeta::new(*payer, true), AccountMeta::new(*stage, false)] }
    }
    pub fn run_staged(&mut self, act: &[u8], sig: &[u8], extra: &[AccountMeta], payer_kp: Option<&Keypair>) -> TransactionResult {
        let pk = payer_kp.map(|k| k.insecure_clone()).unwrap_or_else(|| self.admin.insecure_clone());
        let stage = Keypair::new();
        let ixs = self.create_stage_ix(&pk, &stage, act);
        let r = send(&mut self.svm, &ixs, &pk, &[&stage]);
        if r.is_err() { return r; }
        for ch in self.upload_ixs(&pk.pubkey(), &stage.pubkey(), sig).chunks(4) {
            let r = send(&mut self.svm, ch, &pk, &[]);
            if r.is_err() { return r; }
        }
        let mut last = None;
        for _ in 0..40 {
            let vix = self.verify_ix(&pk.pubkey(), &stage.pubkey(), 3);
            let r = send(&mut self.svm, &[vix], &pk, &[]);
            if r.is_err() { return r; }
            if log_of(&r).contains("signature verified") { last = Some(()); break; }
        }
        assert!(last.is_some(), "verification did not complete");
        let eix = self.execute_ix(&pk.pubkey(), &stage.pubkey(), extra);
        send(&mut self.svm, &[eix], &pk, &[])
    }

    // ---- route builder with a Jupiter-hop (mock venue) ----
    pub fn route_ix(&self, session: &Address, amount_in: u64, min_out: u64, hop_accs: &[AccountMeta], hd: &[u8]) -> Instruction {
        self.route_ix_custom(session, amount_in, min_out, self.t_in, self.t_out, self.fee_to, hop_accs, hd)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn route_ix_custom(&self, session: &Address, amount_in: u64, min_out: u64, t0: Address, t1: Address, fee_to: Address, hop_accs: &[AccountMeta], hd: &[u8]) -> Instruction {
        let mut d = vec![8u8];
        d.extend_from_slice(&amount_in.to_le_bytes());
        d.extend_from_slice(&min_out.to_le_bytes());
        d.push(1);
        d.push(2);
        d.push(hop_accs.len() as u8 + 1);
        d.extend_from_slice(&(hd.len() as u16).to_le_bytes());
        d.extend_from_slice(hd);
        let mut accs = vec![
            AccountMeta::new_readonly(*session, true), AccountMeta::new(self.vault, false), AccountMeta::new_readonly(self.config, false),
            AccountMeta::new(fee_to, false), AccountMeta::new_readonly(self.m_in, false), AccountMeta::new_readonly(tokp(), false),
            AccountMeta::new(t0, false), AccountMeta::new(t1, false),
            AccountMeta::new_readonly(jup(), false),
        ];
        accs.extend_from_slice(hop_accs);
        Instruction { program_id: agg(), data: d, accounts: accs }
    }
}
pub fn hd(mode: u8, a: u64, b: u64) -> Vec<u8> {
    let mut d = JUP_ROUTE.to_vec();
    d.push(mode);
    d.extend_from_slice(&a.to_le_bytes());
    d.extend_from_slice(&b.to_le_bytes());
    d
}

pub fn snap(svm: &LiteSVM, keys: &[Address]) -> Vec<Option<Account>> { keys.iter().map(|k| svm.get_account(k).map(|mut a| { a.rent_epoch = 0; a })).collect() }
pub fn restore(svm: &mut LiteSVM, keys: &[Address], s: &[Option<Account>]) {
    for (k, a) in keys.iter().zip(s) {
        match a { Some(a) => svm.set_account(*k, a.clone()).unwrap(), None => { let _ = svm.set_account(*k, Account::default()); } }
    }
}
pub fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
pub const V_EXPIRY: usize = 113;
pub const V_BUDGETS: usize = 379;
pub const V_PAIRS: usize = 540;
impl World {
    /// Overwrite session parameters directly in the vault account bytes (same layout SetSession writes).
    pub fn patch_vault(&mut self, expiry: i64, pools: &[Address], budget: u64, num: u64, den: u64) {
        let mut a = self.svm.get_account(&self.vault).unwrap();
        a.data[V_EXPIRY..V_EXPIRY + 8].copy_from_slice(&expiry.to_le_bytes());
        a.data[121] = pools.len() as u8;
        for (i, p) in pools.iter().enumerate() { a.data[122 + i * 32..154 + i * 32].copy_from_slice(p.as_ref()); }
        a.data[V_BUDGETS - 1] = 1;
        a.data[V_BUDGETS..V_BUDGETS + 32].copy_from_slice(self.m_in.as_ref());
        a.data[V_BUDGETS + 32..V_BUDGETS + 40].copy_from_slice(&budget.to_le_bytes());
        a.data[V_PAIRS - 1] = 1;
        a.data[V_PAIRS..V_PAIRS + 32].copy_from_slice(self.m_in.as_ref());
        a.data[V_PAIRS + 32..V_PAIRS + 64].copy_from_slice(self.m_out.as_ref());
        a.data[V_PAIRS + 64..V_PAIRS + 72].copy_from_slice(&num.to_le_bytes());
        a.data[V_PAIRS + 72..V_PAIRS + 80].copy_from_slice(&den.to_le_bytes());
        self.svm.set_account(self.vault, a).unwrap();
    }
    pub fn budget_left(&self) -> u64 { u64::from_le_bytes(self.svm.get_account(&self.vault).unwrap().data[V_BUDGETS + 32..V_BUDGETS + 40].try_into().unwrap()) }
    pub fn set_token_amount(&mut self, t: &Address, amt: u64) {
        let mut a = self.svm.get_account(t).unwrap();
        a.data[64..72].copy_from_slice(&amt.to_le_bytes());
        self.svm.set_account(*t, a).unwrap();
    }
    pub fn named(&self) -> Vec<(&'static str, Address)> {
        vec![("vault", self.vault), ("config", self.config), ("fee_to", self.fee_to), ("t_in", self.t_in), ("t_out", self.t_out), ("t_x", self.t_x),
             ("t_in2", self.t_in2), ("m_in", self.m_in), ("m_out", self.m_out), ("m_x", self.m_x), ("tokp", tokp()), ("sys", sysp()), ("jup", jup()), ("cpamm", cpamm()),
             ("dlmm", dlmm()), ("agg", agg()), ("pda", self.pda), ("pin", self.pin), ("pout", self.pout), ("attacker", self.attacker.pubkey()),
             ("att_in", self.att_in), ("att_out", self.att_out), ("session", self.session.pubkey()), ("treasury", self.treasury), ("admin", self.admin.pubkey())]
    }
    pub fn label(&self, a: &Address) -> String { self.named().iter().find(|(_, k)| k == a).map(|(n, _)| n.to_string()).unwrap_or_else(|| a.to_string()) }
}
