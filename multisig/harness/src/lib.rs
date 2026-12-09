#![allow(dead_code, clippy::too_many_arguments)]
use litesvm::types::{FailedTransactionMetadata, TransactionMetadata};
use litesvm::LiteSVM;
use slh_dsa::{Sha2_128f, SigningKey};
use solana_sdk::{
    account::Account,
    bpf_loader_upgradeable::{self, UpgradeableLoaderState},
    clock::Clock,
    compute_budget::ComputeBudgetInstruction,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::Keypair,
    signer::Signer,
    system_instruction, system_program,
    sysvar,
    transaction::Transaction,
};

pub type R = Result<TransactionMetadata, FailedTransactionMetadata>;
pub const CTX: &[u8] = b"QRAFT_GOV_V1";
pub const DOMAIN: &[u8] = b"QRAFT_PQ_GOV_V1";
pub const SIG: usize = 17088;
pub const STAGE_HEADER: usize = 718;
pub const STAGE_BYTES: usize = STAGE_HEADER + SIG;
pub const GOV_BYTES: usize = 228;
pub const PROP_BYTES: usize = 244;
pub const T0: i64 = 1_800_000_000;

pub fn read(p: &str) -> Vec<u8> {
    std::fs::read(p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub fn upto(&mut self, n: usize) -> Vec<u8> {
        let l = self.below(n);
        self.bytes(l)
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

pub fn keygen(set: u8, i: usize) -> SigningKey<Sha2_128f> {
    let a = [set.wrapping_mul(31).wrapping_add(i as u8 * 3 + 1); 16];
    let b = [set.wrapping_mul(17).wrapping_add(i as u8 * 5 + 2); 16];
    let c = [set.wrapping_mul(13).wrapping_add(i as u8 * 7 + 3); 16];
    SigningKey::<Sha2_128f>::slh_keygen_internal(&a, &b, &c)
}
pub fn pk_of(sk: &SigningKey<Sha2_128f>) -> [u8; 32] {
    use slh_dsa::signature::Keypair as _;
    let v = sk.verifying_key().to_bytes();
    let s: &[u8] = v.as_ref();
    s.try_into().unwrap()
}

pub fn act_upgrade(p: &Pubkey, b: &Pubkey, s: &Pubkey) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend_from_slice(p.as_ref());
    v.extend_from_slice(b.as_ref());
    v.extend_from_slice(s.as_ref());
    v
}
pub fn act_setauth(p: &Pubkey, new: &Pubkey) -> Vec<u8> {
    let mut v = vec![1u8];
    v.extend_from_slice(p.as_ref());
    v.extend_from_slice(new.as_ref());
    v
}
pub fn act_cancel(id: u64) -> Vec<u8> {
    let mut v = vec![3u8];
    v.extend_from_slice(&id.to_le_bytes());
    v
}
pub fn act_config(thr: u8, n: u8, tl: u64, keys: &[[u8; 32]]) -> Vec<u8> {
    let mut v = vec![2u8, thr, n];
    v.extend_from_slice(&tl.to_le_bytes());
    for k in keys {
        v.extend_from_slice(k);
    }
    v
}

pub struct Env {
    pub svm: LiteSVM,
    pub payer: Keypair,
    pub prog: Pubkey,
    pub create_key: [u8; 32],
    pub gov: Pubkey,
    pub auth: Pubkey,
    pub set: u8,
    pub sks: Vec<SigningKey<Sha2_128f>>,
    pub pks: Vec<[u8; 32]>,
}

impl Env {
    pub fn base() -> (LiteSVM, Keypair, Pubkey) {
        let mut svm = LiteSVM::new();
        let prog = Pubkey::new_from_array([7u8; 32]);
        svm.add_program(prog, &read("../qraft_pq_gov.so"));
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 1_000_000_000_000).unwrap();
        svm.warp_to_slot(100);
        let mut c: Clock = svm.get_sysvar();
        c.unix_timestamp = T0;
        svm.set_sysvar(&c);
        (svm, payer, prog)
    }
    /// Governance with n keys (keyset `set`), threshold, timelock.
    pub fn new(set: u8, ck: u8, n: usize, thr: u8, tl: u64) -> Env {
        let (svm, payer, prog) = Env::base();
        let sks: Vec<_> = (0..5).map(|i| keygen(set, i)).collect();
        let pks: Vec<_> = sks.iter().map(pk_of).collect();
        let mut e = Env { svm, payer, prog, create_key: [ck; 32], gov: Pubkey::default(), auth: Pubkey::default(), set, sks, pks };
        e.gov = Pubkey::find_program_address(&[b"gov", &e.create_key], &e.prog).0;
        e.auth = Pubkey::find_program_address(&[b"auth", e.gov.as_ref()], &e.prog).0;
        e.create(&e.create_key.clone(), thr, n as u8, tl, &e.pks[..n].concat()).expect("create gov");
        e
    }
    /// Second governance in the same SVM.
    pub fn add_gov(&mut self, set: u8, ck: u8, n: usize, thr: u8, tl: u64) -> Env2 {
        let sks: Vec<_> = (0..5).map(|i| keygen(set, i)).collect();
        let pks: Vec<_> = sks.iter().map(pk_of).collect();
        let create_key = [ck; 32];
        let gov = Pubkey::find_program_address(&[b"gov", &create_key], &self.prog).0;
        let auth = Pubkey::find_program_address(&[b"auth", gov.as_ref()], &self.prog).0;
        self.create(&create_key, thr, n as u8, tl, &pks[..n].concat()).expect("create gov2");
        Env2 { gov, auth, sks, pks }
    }
    pub fn tx(&mut self, ixs: Vec<Instruction>, extra: &[&Keypair]) -> R {
        let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(1_400_000)];
        all.extend(ixs);
        self.svm.expire_blockhash();
        let mut signers: Vec<&Keypair> = vec![&self.payer];
        signers.extend_from_slice(extra);
        let t = Transaction::new_signed_with_payer(&all, Some(&self.payer.pubkey()), &signers, self.svm.latest_blockhash());
        self.svm.send_transaction(t)
    }
    pub fn set_time(&mut self, t: i64) {
        let mut c: Clock = self.svm.get_sysvar();
        c.unix_timestamp = t;
        self.svm.set_sysvar(&c);
    }
    pub fn now(&self) -> i64 {
        self.svm.get_sysvar::<Clock>().unix_timestamp
    }
    pub fn data(&self, k: &Pubkey) -> Vec<u8> {
        self.svm.get_account(k).map(|a| a.data).unwrap_or_default()
    }
    pub fn create_ix(&self, ck: &[u8; 32], thr: u8, n: u8, tl: u64, keys: &[u8]) -> Instruction {
        let gov = Pubkey::find_program_address(&[b"gov", ck], &self.prog).0;
        let mut d = vec![0u8];
        d.extend_from_slice(ck);
        d.push(thr);
        d.push(n);
        d.extend_from_slice(&tl.to_le_bytes());
        d.extend_from_slice(keys);
        Instruction::new_with_bytes(
            self.prog,
            &d,
            vec![AccountMeta::new(self.payer.pubkey(), true), AccountMeta::new(gov, false), AccountMeta::new_readonly(system_program::ID, false)],
        )
    }
    pub fn create(&mut self, ck: &[u8; 32], thr: u8, n: u8, tl: u64, keys: &[u8]) -> R {
        let ix = self.create_ix(ck, thr, n, tl, keys);
        self.tx(vec![ix], &[])
    }
    pub fn propose_ix(&self, gov: &Pubkey, prop: &Pubkey, action: &[u8]) -> Instruction {
        let mut d = vec![1u8];
        d.extend_from_slice(action);
        Instruction::new_with_bytes(
            self.prog,
            &d,
            vec![
                AccountMeta::new(self.payer.pubkey(), true),
                AccountMeta::new(*gov, false),
                AccountMeta::new(*prop, false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
        )
    }
    pub fn next_id(&self, gov: &Pubkey) -> u64 {
        u64::from_le_bytes(self.data(gov)[50..58].try_into().unwrap())
    }
    pub fn prop_key(&self, gov: &Pubkey, id: u64) -> Pubkey {
        Pubkey::find_program_address(&[b"prop", gov.as_ref(), &id.to_le_bytes()], &self.prog).0
    }
    pub fn propose_on(&mut self, gov: Pubkey, action: &[u8]) -> Result<Pubkey, FailedTransactionMetadata> {
        let id = self.next_id(&gov);
        let prop = self.prop_key(&gov, id);
        let ix = self.propose_ix(&gov, &prop, action);
        self.tx(vec![ix], &[]).map(|_| prop)
    }
    pub fn propose(&mut self, action: &[u8]) -> Result<Pubkey, FailedTransactionMetadata> {
        self.propose_on(self.gov, action)
    }
    /// Message exactly as the program builds it, from live on-chain state.
    pub fn message(&self, gov: &Pubkey, prop: &Pubkey) -> Vec<u8> {
        let p = self.data(prop);
        let n = p[67] as usize;
        let mut m = DOMAIN.to_vec();
        m.extend_from_slice(self.prog.as_ref());
        m.extend_from_slice(gov.as_ref());
        m.extend_from_slice(&p[40..56]);
        m.push(n as u8);
        m.extend_from_slice(&p[68..68 + n]);
        m
    }
    pub fn sign_msg(sk: &SigningKey<Sha2_128f>, msg: &[u8]) -> Vec<u8> {
        let s = sk.try_sign_with_context(msg, CTX, None).unwrap();
        let v = s.to_bytes();
        let b: &[u8] = v.as_ref();
        assert_eq!(b.len(), SIG);
        b.to_vec()
    }
    pub fn stage_acct_tx(&mut self, up: &Keypair, idx: u8, prop: &Pubkey, owner: Pubkey) -> Result<Keypair, FailedTransactionMetadata> {
        let stage = Keypair::new();
        let rent = self.svm.minimum_balance_for_rent_exemption(STAGE_BYTES);
        let c = system_instruction::create_account(&self.payer.pubkey(), &stage.pubkey(), rent, STAGE_BYTES as u64, &owner);
        let i = self.init_stage_ix(&up.pubkey(), &stage.pubkey(), prop, idx);
        self.tx(vec![c, i], &[&stage, up]).map(|_| stage)
    }
    pub fn make_stage(&mut self, up: &Keypair, idx: u8, prop: &Pubkey) -> Result<Keypair, FailedTransactionMetadata> {
        self.stage_acct_tx(up, idx, prop, self.prog)
    }
    pub fn init_stage_ix(&self, up: &Pubkey, stage: &Pubkey, prop: &Pubkey, idx: u8) -> Instruction {
        Instruction::new_with_bytes(
            self.prog,
            &[2, idx],
            vec![AccountMeta::new_readonly(*up, true), AccountMeta::new(*stage, true), AccountMeta::new_readonly(*prop, false)],
        )
    }
    pub fn upload_ix(&self, up: &Pubkey, stage: &Pubkey, off: u32, chunk: &[u8]) -> Instruction {
        let mut d = vec![3u8];
        d.extend_from_slice(&off.to_le_bytes());
        d.extend_from_slice(chunk);
        Instruction::new_with_bytes(self.prog, &d, vec![AccountMeta::new_readonly(*up, true), AccountMeta::new(*stage, false)])
    }
    pub fn upload_all(&mut self, up: &Keypair, stage: &Pubkey, sig: &[u8]) -> R {
        let mut off = 0;
        let mut last = None;
        while off < sig.len() {
            let end = (off + 900).min(sig.len());
            let ix = self.upload_ix(&up.pubkey(), stage, off as u32, &sig[off..end]);
            last = Some(self.tx(vec![ix], &[up])?);
            off = end;
        }
        Ok(last.unwrap())
    }
    pub fn seal_ix(&self, stage: &Pubkey, prop: &Pubkey, gov: &Pubkey) -> Instruction {
        Instruction::new_with_bytes(
            self.prog,
            &[4],
            vec![AccountMeta::new(*stage, false), AccountMeta::new_readonly(*prop, false), AccountMeta::new_readonly(*gov, false)],
        )
    }
    pub fn verify_ix(&self, stage: &Pubkey, count: u8, phase: u8) -> Instruction {
        Instruction::new_with_bytes(self.prog, &[5, count, phase], vec![AccountMeta::new(*stage, false)])
    }
    pub fn phase(&self, stage: &Pubkey) -> (u8, u8) {
        let d = self.data(stage);
        (d[73], d[110])
    }
    /// Runs verify one step per tx until state 2. Returns Err on the first failing tx.
    pub fn verify_all(&mut self, stage: &Pubkey) -> R {
        let mut last = None;
        for ph in 0..55u8 {
            let ix = self.verify_ix(stage, 1, ph);
            last = Some(self.tx(vec![ix], &[])?);
        }
        Ok(last.unwrap())
    }
    pub fn approve_ix(&self, stage: &Pubkey, prop: &Pubkey, gov: &Pubkey) -> Instruction {
        Instruction::new_with_bytes(
            self.prog,
            &[6],
            vec![AccountMeta::new(*stage, false), AccountMeta::new(*prop, false), AccountMeta::new_readonly(*gov, false)],
        )
    }
    pub fn close_ix(&self, up: &Pubkey, stage: &Pubkey) -> Instruction {
        Instruction::new_with_bytes(self.prog, &[8], vec![AccountMeta::new(*up, true), AccountMeta::new(*stage, false)])
    }
    /// Honest signer flow: stage, upload valid signature, seal, verify, approve.
    pub fn approve_full(&mut self, prop: &Pubkey, idx: usize) -> R {
        let gov = self.gov;
        self.approve_full_on(gov, prop, idx, false)
    }
    pub fn approve_full_on(&mut self, gov: Pubkey, prop: &Pubkey, idx: usize, skip_approve: bool) -> R {
        let msg = self.message(&gov, prop);
        let sig = Env::sign_msg(&self.sks[idx], &msg);
        self.approve_with_sig(gov, prop, idx, &sig, skip_approve)
    }
    pub fn approve_with_sig(&mut self, gov: Pubkey, prop: &Pubkey, idx: usize, sig: &[u8], skip_approve: bool) -> R {
        let up = Keypair::new();
        self.svm.airdrop(&up.pubkey(), 1_000_000).unwrap();
        let stage = self.make_stage(&up, idx as u8, prop)?;
        self.upload_all(&up, &stage.pubkey(), sig)?;
        let s = self.seal_ix(&stage.pubkey(), prop, &gov);
        self.tx(vec![s], &[])?;
        self.verify_all(&stage.pubkey())?;
        if skip_approve {
            return self.tx(vec![], &[]);
        }
        let a = self.approve_ix(&stage.pubkey(), prop, &gov);
        self.tx(vec![a], &[])
    }
    pub fn execute_metas(&self, prop: &Pubkey, gov: &Pubkey, auth: &Pubkey, extra: Vec<AccountMeta>) -> Instruction {
        let mut m = vec![AccountMeta::new(*prop, false), AccountMeta::new(*gov, false), AccountMeta::new_readonly(*auth, false)];
        m.extend(extra);
        Instruction::new_with_bytes(self.prog, &[7], m)
    }
    pub fn execute_simple(&mut self, prop: &Pubkey, extra: Vec<AccountMeta>) -> R {
        let ix = self.execute_metas(prop, &self.gov.clone(), &self.auth.clone(), extra);
        self.tx(vec![ix], &[])
    }
    pub fn approvals(&self, prop: &Pubkey) -> (u8, u8, i64) {
        let d = self.data(prop);
        (d[56], d[57], i64::from_le_bytes(d[58..66].try_into().unwrap()))
    }
    // ---- BPF upgradeable loader fixtures ----
    pub fn add_upgradeable(&mut self, program: Pubkey, elf: &[u8], authority: Option<Pubkey>, cap: usize) -> Pubkey {
        let pd = Pubkey::find_program_address(&[program.as_ref()], &bpf_loader_upgradeable::id()).0;
        let mut d = bincode::serialize(&UpgradeableLoaderState::ProgramData { slot: 1, upgrade_authority_address: authority }).unwrap();
        assert_eq!(d.len(), 45);
        d.extend_from_slice(elf);
        d.resize(45 + cap, 0);
        let l = self.svm.minimum_balance_for_rent_exemption(d.len());
        self.svm.set_account(pd, Account { lamports: l, data: d, owner: bpf_loader_upgradeable::id(), executable: false, rent_epoch: 0 }).unwrap();
        let pdat = bincode::serialize(&UpgradeableLoaderState::Program { programdata_address: pd }).unwrap();
        let l = self.svm.minimum_balance_for_rent_exemption(pdat.len());
        self.svm.set_account(program, Account { lamports: l, data: pdat, owner: bpf_loader_upgradeable::id(), executable: true, rent_epoch: 0 }).unwrap();
        pd
    }
    pub fn add_buffer(&mut self, key: Pubkey, elf: &[u8], authority: Pubkey) {
        let mut d = bincode::serialize(&UpgradeableLoaderState::Buffer { authority_address: Some(authority) }).unwrap();
        assert_eq!(d.len(), 37);
        d.extend_from_slice(elf);
        let l = self.svm.minimum_balance_for_rent_exemption(d.len());
        self.svm.set_account(key, Account { lamports: l, data: d, owner: bpf_loader_upgradeable::id(), executable: false, rent_epoch: 0 }).unwrap();
    }
    pub fn pd_authority(&self, program: &Pubkey) -> Option<Pubkey> {
        let pd = Pubkey::find_program_address(&[program.as_ref()], &bpf_loader_upgradeable::id()).0;
        let d = self.data(&pd);
        if d[12] == 1 { Some(Pubkey::new_from_array(d[13..45].try_into().unwrap())) } else { None }
    }
    pub fn pd_elf(&self, program: &Pubkey) -> Vec<u8> {
        let pd = Pubkey::find_program_address(&[program.as_ref()], &bpf_loader_upgradeable::id()).0;
        self.data(&pd)[45..].to_vec()
    }
    pub fn pd_of(program: &Pubkey) -> Pubkey {
        Pubkey::find_program_address(&[program.as_ref()], &bpf_loader_upgradeable::id()).0
    }
    pub fn upgrade_metas(program: &Pubkey, buffer: &Pubkey, spill: &Pubkey) -> Vec<AccountMeta> {
        vec![
            AccountMeta::new(Env::pd_of(program), false),
            AccountMeta::new(*program, false),
            AccountMeta::new(*buffer, false),
            AccountMeta::new(*spill, false),
            AccountMeta::new_readonly(sysvar::rent::id(), false),
            AccountMeta::new_readonly(sysvar::clock::id(), false),
            AccountMeta::new_readonly(bpf_loader_upgradeable::id(), false),
        ]
    }
    pub fn setauth_metas(program: &Pubkey, new: Option<&Pubkey>) -> Vec<AccountMeta> {
        let mut v = vec![
            AccountMeta::new(Env::pd_of(program), false),
            AccountMeta::new_readonly(*program, false),
            AccountMeta::new_readonly(bpf_loader_upgradeable::id(), false),
        ];
        if let Some(n) = new {
            v.push(AccountMeta::new_readonly(*n, false));
        }
        v
    }
}

pub struct Env2 {
    pub gov: Pubkey,
    pub auth: Pubkey,
    pub sks: Vec<SigningKey<Sha2_128f>>,
    pub pks: Vec<[u8; 32]>,
}

pub struct Rep {
    pub name: String,
    pub cases: usize,
    pub viol: Vec<String>,
}
fn last_logs(r: &FailedTransactionMetadata) -> String {
    let l: Vec<_> = r.meta.logs.iter().rev().take(2).cloned().collect();
    format!("{:?} | {}", r.err, l.into_iter().rev().collect::<Vec<_>>().join(" / "))
}
impl Rep {
    pub fn new(n: &str) -> Rep {
        Rep { name: n.into(), cases: 0, viol: vec![] }
    }
    /// The action must be rejected.
    pub fn reject(&mut self, case: &str, r: R) {
        self.cases += 1;
        match r {
            Err(e) => println!("  [{}] REJECTED ok  {} -> {}", self.name, case, last_logs(&e)),
            Ok(m) => {
                let v = format!("VIOLATION {} : accepted. logs={:?}", case, m.logs);
                println!("  [{}] {}", self.name, v);
                self.viol.push(v);
            }
        }
    }
    /// The action must succeed (positive control).
    pub fn accept(&mut self, case: &str, r: R) {
        self.cases += 1;
        match r {
            Ok(m) => println!("  [{}] ACCEPTED ok  {} (cu={})", self.name, case, m.compute_units_consumed),
            Err(e) => {
                let v = format!("CONTROL-FAILED {} : {}", case, last_logs(&e));
                println!("  [{}] {}\n    logs={:?}", self.name, v, e.meta.logs);
                self.viol.push(v);
            }
        }
    }
    pub fn check(&mut self, case: &str, cond: bool, detail: String) {
        self.cases += 1;
        if cond {
            println!("  [{}] CHECK ok  {}", self.name, case);
        } else {
            let v = format!("VIOLATION {} : {}", case, detail);
            println!("  [{}] {}", self.name, v);
            self.viol.push(v);
        }
    }
    pub fn done(self) {
        println!("== {}: {} cases, {} violations", self.name, self.cases, self.viol.len());
        assert!(self.viol.is_empty(), "{:?}", self.viol);
    }
}
