//! TEST ONLY: a hostile/honest stand-in loaded at the Jupiter address on the isolated validator.
//! data: 8-byte discriminator | mode u8 | take u64 | give u64
//! accounts: token program, user (signer), user_src (w), user_dst (w), venue_in (w), venue_out (w), venue_auth, src_mint, dst_mint, [extra (w)]
//! modes: 0 honest (take from user, give from venue), 1 approve delegate on user_src, 2 set close authority on user_src,
//! 3 take only, give nothing, 4 re-enter caller program (extra = caller program), 5 take from extra account
#![allow(unexpected_cfgs)]
use solana_program::{account_info::AccountInfo, entrypoint, entrypoint::ProgramResult, instruction::{AccountMeta, Instruction}, program::{invoke, invoke_signed}, pubkey::Pubkey};
entrypoint!(process);
fn tx(tp: &Pubkey, from: &Pubkey, to: &Pubkey, auth: &Pubkey, amt: u64) -> Instruction {
    let mut d = vec![3u8]; d.extend_from_slice(&amt.to_le_bytes());
    Instruction { program_id: *tp, accounts: vec![AccountMeta::new(*from, false), AccountMeta::new(*to, false), AccountMeta::new_readonly(*auth, true)], data: d }
}
pub fn process(program: &Pubkey, a: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let mode = data[8];
    let take = u64::from_le_bytes(data[9..17].try_into().unwrap());
    let give = u64::from_le_bytes(data[17..25].try_into().unwrap());
    let (tp, user, src, dst, vin, vout, vauth) = (&a[0], &a[1], &a[2], &a[3], &a[4], &a[5], &a[6]);
    let (_, bump) = Pubkey::find_program_address(&[b"auth"], program);
    let seeds: &[&[u8]] = &[b"auth", &[bump]];
    match mode {
        0 | 3 => {
            invoke(&tx(tp.key, src.key, vin.key, user.key, take), &[src.clone(), vin.clone(), user.clone(), tp.clone()])?;
            if mode == 0 { invoke_signed(&tx(tp.key, vout.key, dst.key, vauth.key, give), &[vout.clone(), dst.clone(), vauth.clone(), tp.clone()], &[seeds])?; }
        }
        1 => {
            invoke(&tx(tp.key, src.key, vin.key, user.key, take), &[src.clone(), vin.clone(), user.clone(), tp.clone()])?;
            invoke_signed(&tx(tp.key, vout.key, dst.key, vauth.key, give), &[vout.clone(), dst.clone(), vauth.clone(), tp.clone()], &[seeds])?;
            let mut d = vec![4u8]; d.extend_from_slice(&u64::MAX.to_le_bytes());
            invoke(&Instruction { program_id: *tp.key, accounts: vec![AccountMeta::new(*src.key, false), AccountMeta::new_readonly(*vauth.key, false), AccountMeta::new_readonly(*user.key, true)], data: d }, &[src.clone(), vauth.clone(), user.clone(), tp.clone()])?;
        }
        2 => {
            invoke(&tx(tp.key, src.key, vin.key, user.key, take), &[src.clone(), vin.clone(), user.clone(), tp.clone()])?;
            invoke_signed(&tx(tp.key, vout.key, dst.key, vauth.key, give), &[vout.clone(), dst.clone(), vauth.clone(), tp.clone()], &[seeds])?;
            let mut d = vec![6u8, 3u8, 1u8]; d.extend_from_slice(vauth.key.as_ref());
            invoke(&Instruction { program_id: *tp.key, accounts: vec![AccountMeta::new(*src.key, false), AccountMeta::new_readonly(*user.key, true)], data: d }, &[src.clone(), user.clone(), tp.clone()])?;
        }
        4 => {
            let caller = &a[9];
            invoke(&Instruction { program_id: *caller.key, accounts: vec![], data: vec![7] }, &[caller.clone()])?;
        }
        _ => {
            let extra = &a[9];
            invoke(&tx(tp.key, extra.key, vin.key, user.key, take), &[extra.clone(), vin.clone(), user.clone(), tp.clone()])?;
            invoke_signed(&tx(tp.key, vout.key, dst.key, vauth.key, give), &[vout.clone(), dst.clone(), vauth.clone(), tp.clone()], &[seeds])?;
        }
    }
    Ok(())
}
