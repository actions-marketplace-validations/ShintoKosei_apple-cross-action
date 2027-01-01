// SPDX-License-Identifier: Apache-2.0
//! **Native `LoongArch64` (`EM_LOONGARCH=258`) & `RISC-V 64` (`EM_RISCV=243`)
//! 68-Opcode Machine-Code Backends + Pure-Rust `ELF64` Relocatable `.o` Serializer**.
//!
//! Lowers `gpu_cc`'s unified 4-word SSA/register IR (`&[[u32; 4]]`) directly into fixed-width
//! 32-bit `LoongArch64` (`LP64D`) and `RISC-V 64` (`RV64IMAFD` `LP64D`) machine code using the
//! Lean 4 `bv_decide`-verified bitfield encoders in `crate::verified_isa`, and serializes standard
//! `ELF64` (`ET_REL`) object files linkable by `ld.lld` / `gnu-ld`.

use crate::verified_isa::{
    verified_la64_encode_b21, verified_la64_encode_b26, verified_rv64_encode_btype,
    verified_rv64_encode_jal, verified_rv64_split_pcrel_hi20_lo12,
};

pub const EM_RISCV: u16 = 243;
pub const EM_LOONGARCH: u16 = 258;

pub const EF_RISCV_FLOAT_ABI_DOUBLE: u32 = 0x0000_0004;
pub const EF_LARCH_ABI_LP64D: u32 = 0x0000_0043; // LP64D (0x03) | OBJABI_V1 (0x40)

// Standard ELF64 Relocation Types
pub const R_RISCV_CALL_PLT: u32 = 19;
pub const R_RISCV_PCREL_HI20: u32 = 23;
pub const R_RISCV_PCREL_LO12_I: u32 = 24;

pub const R_LARCH_B26: u32 = 64;
pub const R_LARCH_PCALA_HI20: u32 = 71;
pub const R_LARCH_PCALA_LO12: u32 = 72;

#[derive(Debug, Clone)]
pub struct MultiArchEncodedText {
    pub bytes: Vec<u8>,
    /// Byte offset of each IR instruction `[0..=ir_ops.len()]`.
    pub ir_byte_offsets: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfTargetIsa {
    LoongArch64,
    Riscv64,
}

#[derive(Debug, Clone)]
pub struct ElfRelocSpec {
    pub offset: u64,
    pub sym_name: String,
    pub r_type: u32,
    pub addend: i64,
}

#[derive(Debug, Clone)]
pub struct ElfSymbolSpec {
    pub name: String,
    pub section_idx: u16, // 0 = SHN_UNDEF, 1 = .text, 2 = .rodata, 3 = .data
    pub value: u64,
    pub size: u64,
    pub is_global: bool,
    pub is_func: bool,
}

#[inline(always)]
fn decode_simm26(imm: u32) -> isize {
    let raw = imm & 0x03FF_FFFF;
    (((raw << 6) as i32) >> 6) as isize
}

#[inline(always)]
fn decode_simm19(imm: u32) -> isize {
    let raw = imm & 0x0007_FFFF;
    (((raw << 13) as i32) >> 13) as isize
}

// ============================================================================
// 1. LoongArch64 (`LA64` LP64D) 68-Opcode Native Backend
// ============================================================================

/// Map unified `gpu_cc` virtual register `0..=31` to LoongArch64 LP64D GPR `$r0..$r31`.
/// (`$r12 = $t0`, `$r13 = $t1`, `$r21` reserved; `$t0`/`$t1` used exclusively as encoder scratch).
#[inline(always)]
pub const fn vreg_to_la64_gpr(vreg: u32) -> u8 {
    match vreg & 0x1F {
        31 => 0,       // $zero ($r0)
        0 => 4,        // $a0 ($r4)
        1 => 5,        // $a1 ($r5)
        2 => 6,        // $a2 ($r6)
        3 => 7,        // $a3 ($r7)
        4 => 8,        // $a4 ($r8)
        5 => 9,        // $a5 ($r9)
        6 => 10,       // $a6 ($r10)
        7 => 11,       // $a7 ($r11)
        8 => 14,       // $t2 ($r14)
        9 => 15,       // $t3 ($r15)
        10 => 16,      // $t4 ($r16)
        11 => 17,      // $t5 ($r17)
        12 => 18,      // $t6 ($r18)
        13 => 19,      // $t7 ($r19)
        14 => 20,      // $t8 ($r20)
        15 => 23,      // $s0 ($r23)
        16 => 14,      // alias scratch -> $t2
        17 => 15,      // alias scratch -> $t3
        18 => 24,      // $s1 ($r24)
        19 => 24,      // $s1 ($r24)
        20 => 25,      // $s2 ($r25)
        21 => 26,      // $s3 ($r26)
        22 => 27,      // $s4 ($r27)
        23 => 28,      // $s5 ($r28)
        24 => 29,      // $s6 ($r29)
        25 => 30,      // $s7 ($r30)
        26 => 31,      // $s8 ($r31)
        27 => 23,      // $s0 ($r23)
        28 => 20,      // $t8 ($r20)
        29 => 22,      // $fp ($r22)
        30 => 1,       // $ra ($r1)
        _ => 0,
    }
}

#[inline(always)]
const fn la64_3r(op17: u32, rk: u8, rj: u8, rd: u8) -> u32 {
    (op17 << 15) | (((rk as u32) & 0x1F) << 10) | (((rj as u32) & 0x1F) << 5) | ((rd as u32) & 0x1F)
}

#[inline(always)]
const fn la64_2r(op22: u32, rj: u8, rd: u8) -> u32 {
    (op22 << 10) | (((rj as u32) & 0x1F) << 5) | ((rd as u32) & 0x1F)
}

#[inline(always)]
const fn la64_2ri12(op10: u32, imm12: i32, rj: u8, rd: u8) -> u32 {
    (op10 << 22)
        | (((imm12 as u32) & 0xFFF) << 10)
        | (((rj as u32) & 0x1F) << 5)
        | ((rd as u32) & 0x1F)
}

#[inline(always)]
const fn la64_1ri20(op7: u32, si20: i32, rd: u8) -> u32 {
    (op7 << 25) | (((si20 as u32) & 0xFFFFF) << 5) | ((rd as u32) & 0x1F)
}

fn la64_emit_u32(bytes: &mut Vec<u8>, inst: u32) {
    bytes.extend_from_slice(&inst.to_le_bytes());
}

fn la64_emit_li64(bytes: &mut Vec<u8>, rd: u8, val: u64) {
    if rd == 0 {
        la64_emit_u32(bytes, la64_2ri12(0x00D, 0, 0, 0)); // ANDI $zero, $zero, 0 (NOP)
        return;
    }
    let sval = val as i64;
    if (-2048..=2047).contains(&sval) {
        la64_emit_u32(bytes, la64_2ri12(0x00B, sval as i32, 0, rd)); // ADDI.D rd, $zero, simm12
        return;
    }
    if val <= 0xFFF {
        la64_emit_u32(bytes, la64_2ri12(0x00E, val as i32, 0, rd)); // ORI rd, $zero, uimm12
        return;
    }
    let lo12 = (val & 0xFFF) as i32;
    let hi20 = ((val >> 12) & 0xFFFFF) as i32;
    la64_emit_u32(bytes, la64_1ri20(0x0A, hi20, rd)); // LU12I.W rd, hi20
    if lo12 != 0 {
        la64_emit_u32(bytes, la64_2ri12(0x00E, lo12, rd, rd)); // ORI rd, rd, lo12
    }
    let sext32 = (((val & 0xFFFF_FFFF) as i32) as i64) as u64;
    if sext32 != val {
        let mid20 = ((val >> 32) & 0xFFFFF) as i32;
        la64_emit_u32(bytes, la64_1ri20(0x0B, mid20, rd)); // LU32I.D rd, mid20
        let top12 = ((val >> 52) & 0xFFF) as i32;
        if top12 != 0 || ((mid20 & 0x80000) != 0) {
            la64_emit_u32(bytes, la64_2ri12(0x00C, top12, rd, rd)); // LU52I.D rd, rd, top12
        }
    }
}

fn la64_emit_add_sp_offset(bytes: &mut Vec<u8>, rd: u8, base: u8, offset: i32, scratch: u8) {
    if (-2048..=2047).contains(&offset) {
        la64_emit_u32(bytes, la64_2ri12(0x00B, offset, base, rd)); // ADDI.D rd, base, offset
    } else {
        la64_emit_li64(bytes, scratch, offset as i64 as u64);
        la64_emit_u32(bytes, la64_3r(0x00021, scratch, base, rd)); // ADD.D rd, base, scratch
    }
}

/// Encode unified 68-opcode `gpu_cc` IR into native `LoongArch64` (`LP64D`) machine code.
pub fn cpu_encode_loongarch64_ir(ir_ops: &[[u32; 4]]) -> MultiArchEncodedText {
    const RA: u8 = 1;
    const SP: u8 = 3;
    const T0: u8 = 12;
    const T1: u8 = 13;
    const FP: u8 = 22;
    // Save $ra, $fp, and $s0..$s8 ($r23..$r31) = 11 regs -> 96 bytes (16B-aligned!) in prologue frame!
    const PROLOGUE_SAVE_BYTES: i32 = 96;

    let n = ir_ops.len();
    let mut bytes = Vec::with_capacity(n * 8);
    let mut ir_byte_offsets = Vec::with_capacity(n + 1);
    // (byte_pos_of_branch_inst, branch_pc_ir_idx, target_pc_ir_idx, is_b26, rj_for_b21, op6)
    let mut branch_patches: Vec<(usize, usize, usize, bool, u8, u8)> = Vec::new();
    let mut last_cmp_lhs: u8 = 0;
    let mut last_cmp_rhs: u8 = 0;

    for (pc, &ir) in ir_ops.iter().enumerate() {
        ir_byte_offsets.push(bytes.len() as u32);
        let [op, regs, imm, aux] = ir;
        let v_rd = regs & 0x1F;
        let v_rn = (regs >> 8) & 0x1F;
        let v_rm = (regs >> 16) & 0x1F;
        let cond = (regs >> 24) & 0xF;

        let rd = vreg_to_la64_gpr(v_rd);
        let rn = vreg_to_la64_gpr(v_rn);
        let rm = vreg_to_la64_gpr(v_rm);

        let fd = (v_rd & 0xF) as u8;
        let fn_reg = (v_rn & 0xF) as u8;
        let fm = (v_rm & 0xF) as u8;

        match op {
            0 => la64_emit_u32(&mut bytes, la64_2ri12(0x00D, 0, 0, 0)), // NOP (`andi $zero, $zero, 0`)
            1 => {
                // OP_STP_FP_LR_PRE: allocate 96B save area & store $ra, $fp, $s0..$s8
                la64_emit_u32(&mut bytes, la64_2ri12(0x00B, -PROLOGUE_SAVE_BYTES, SP, SP));
                la64_emit_u32(&mut bytes, la64_2ri12(0x0A7, 0, SP, FP));
                la64_emit_u32(&mut bytes, la64_2ri12(0x0A7, 8, SP, RA));
                for (i, sreg) in (23u8..=31u8).enumerate() {
                    la64_emit_u32(&mut bytes, la64_2ri12(0x0A7, 16 + (i as i32) * 8, SP, sreg));
                }
            }
            2 => {
                // OP_LDP_FP_LR_POST: restore $fp, $ra, $s0..$s8 & free 96B
                la64_emit_u32(&mut bytes, la64_2ri12(0x0A3, 0, SP, FP));
                la64_emit_u32(&mut bytes, la64_2ri12(0x0A3, 8, SP, RA));
                for (i, sreg) in (23u8..=31u8).enumerate() {
                    la64_emit_u32(&mut bytes, la64_2ri12(0x0A3, 16 + (i as i32) * 8, SP, sreg));
                }
                la64_emit_u32(&mut bytes, la64_2ri12(0x00B, PROLOGUE_SAVE_BYTES, SP, SP));
            }
            3 => {
                // OP_MOV_FP_SP: `OR $fp, $sp, $zero`
                la64_emit_u32(&mut bytes, la64_3r(0x0002A, 0, SP, FP));
            }
            4 => {
                if imm > 0 {
                    la64_emit_add_sp_offset(&mut bytes, SP, SP, -(imm as i32), T0);
                }
            }
            5 => {
                if imm > 0 {
                    la64_emit_add_sp_offset(&mut bytes, SP, SP, imm as i32, T0);
                }
            }
            6 => {
                // OP_RET: `JIRL $zero, $ra, 0`
                la64_emit_u32(&mut bytes, (0x13 << 26) | ((RA as u32) << 5));
            }
            7 => {
                let val = ((imm & 0xFFFF) as u64) << ((aux & 3) * 16);
                la64_emit_li64(&mut bytes, rd, val);
            }
            8 => {
                let shift = (aux & 3) * 16;
                let mask = !(0xFFFFu64 << shift);
                let bits = ((imm & 0xFFFF) as u64) << shift;
                la64_emit_li64(&mut bytes, T0, mask);
                la64_emit_u32(&mut bytes, la64_3r(0x00029, T0, rd, rd)); // AND rd, rd, T0
                if bits != 0 {
                    la64_emit_li64(&mut bytes, T0, bits);
                    la64_emit_u32(&mut bytes, la64_3r(0x0002A, T0, rd, rd)); // OR rd, rd, T0
                }
            }
            9 => {
                let val = !(((imm & 0xFFFF) as u64) << ((aux & 3) * 16));
                la64_emit_li64(&mut bytes, rd, val);
            }
            10 => la64_emit_u32(&mut bytes, la64_3r(0x00021, rm, rn, rd)), // ADD.D
            11 => la64_emit_u32(&mut bytes, la64_3r(0x00023, rm, rn, rd)), // SUB.D
            12 => la64_emit_u32(&mut bytes, la64_3r(0x0003B, rm, rn, rd)), // MUL.D
            13 => la64_emit_u32(&mut bytes, la64_3r(0x00044, rm, rn, rd)), // DIV.D
            39 => la64_emit_u32(&mut bytes, la64_3r(0x00046, rm, rn, rd)), // DIV.DU
            14 => {
                // OP_MSUB_X: rd = ra - (rn * rm)
                let ra = vreg_to_la64_gpr(aux & 0x1F);
                la64_emit_u32(&mut bytes, la64_3r(0x0003B, rm, rn, T0)); // MUL.D T0, rn, rm
                la64_emit_u32(&mut bytes, la64_3r(0x00023, T0, ra, rd)); // SUB.D rd, ra, T0
            }
            15 => la64_emit_u32(&mut bytes, la64_3r(0x00029, rm, rn, rd)), // AND
            16 => la64_emit_u32(&mut bytes, la64_3r(0x0002A, rm, rn, rd)), // OR
            17 => la64_emit_u32(&mut bytes, la64_3r(0x0002B, rm, rn, rd)), // XOR
            18 => la64_emit_u32(&mut bytes, la64_3r(0x00031, rm, rn, rd)), // SLL.D
            19 => la64_emit_u32(&mut bytes, la64_3r(0x00033, rm, rn, rd)), // SRA.D
            40 => la64_emit_u32(&mut bytes, la64_3r(0x00032, rm, rn, rd)), // SRL.D
            20 => {
                // OP_CMP_X: stage operands into T0, T1 for subsequent OP_CSET_X
                la64_emit_u32(&mut bytes, la64_3r(0x0002A, 0, rn, T0));
                la64_emit_u32(&mut bytes, la64_3r(0x0002A, 0, rm, T1));
                last_cmp_lhs = T0;
                last_cmp_rhs = T1;
            }
            21 => {
                // OP_CSET_X (`aux == 1` after FCMP.D -> read `$fcc0` built in op 65 / compare; `aux == 0` integer)
                if aux == 1 {
                    // Float compare stored operands in $f24/$f25 during op 65!
                    let fcmp_cond5: u32 = match cond {
                        0 => 0x04,  // CEQ (`a == b` && !NaN)
                        1 => 0x18,  // CUNE (`a != b` || NaN)
                        3 => 0x02,  // CLT (`a < b` && !NaN)
                        9 => 0x06,  // CLE (`a <= b` && !NaN)
                        _ => 0x02,  // GE/GT handled by swapping fj/fk below!
                    };
                    let (fj, fk) = if matches!(cond, 10 | 2) {
                        // GE (`a >= b` <=> `b <= a` -> CLE(fk=a, fj=b))
                        la64_emit_u32(&mut bytes, (0x0C2 << 20) | (0x06 << 15) | (24 << 10) | (25 << 5));
                        (25u32, 24u32)
                    } else if matches!(cond, 12 | 8) {
                        // GT (`a > b` <=> `b < a` -> CLT(fk=a, fj=b))
                        la64_emit_u32(&mut bytes, (0x0C2 << 20) | (0x02 << 15) | (24 << 10) | (25 << 5));
                        (25u32, 24u32)
                    } else {
                        la64_emit_u32(&mut bytes, (0x0C2 << 20) | (fcmp_cond5 << 15) | (25 << 10) | (24 << 5));
                        (24u32, 25u32)
                    };
                    let _ = (fj, fk);
                    // MOVCF2GR rd, $fcc0 (`0x00453C << 10 | rd`)
                    la64_emit_u32(&mut bytes, la64_2r(0x004537, 0, rd));
                } else {
                    let lhs = last_cmp_lhs;
                    let rhs = last_cmp_rhs;
                    match cond {
                        0 => {
                            // EQ: XOR rd, lhs, rhs; SLTUI rd, rd, 1
                            la64_emit_u32(&mut bytes, la64_3r(0x0002B, rhs, lhs, rd));
                            la64_emit_u32(&mut bytes, la64_2ri12(0x009, 1, rd, rd));
                        }
                        1 => {
                            // NE: XOR rd, lhs, rhs; SLTU rd, $zero, rd
                            la64_emit_u32(&mut bytes, la64_3r(0x0002B, rhs, lhs, rd));
                            la64_emit_u32(&mut bytes, la64_3r(0x00025, rd, 0, rd));
                        }
                        2 => {
                            // HS (unsigned >=): SLTU rd, lhs, rhs; XORI rd, rd, 1 (`ORI`/XOR via SLTUI)
                            la64_emit_u32(&mut bytes, la64_3r(0x00025, rhs, lhs, rd));
                            la64_emit_u32(&mut bytes, la64_2ri12(0x009, 1, rd, rd));
                        }
                        3 => la64_emit_u32(&mut bytes, la64_3r(0x00025, rhs, lhs, rd)), // LO: SLTU
                        8 => la64_emit_u32(&mut bytes, la64_3r(0x00025, lhs, rhs, rd)), // HI: SLTU rhs < lhs
                        9 => {
                            // LS (unsigned <=): !(rhs < lhs)
                            la64_emit_u32(&mut bytes, la64_3r(0x00025, lhs, rhs, rd));
                            la64_emit_u32(&mut bytes, la64_2ri12(0x009, 1, rd, rd));
                        }
                        10 => {
                            // GE (signed >=): !(lhs < rhs)
                            la64_emit_u32(&mut bytes, la64_3r(0x00024, rhs, lhs, rd));
                            la64_emit_u32(&mut bytes, la64_2ri12(0x009, 1, rd, rd));
                        }
                        11 => la64_emit_u32(&mut bytes, la64_3r(0x00024, rhs, lhs, rd)), // LT: SLT
                        12 => la64_emit_u32(&mut bytes, la64_3r(0x00024, lhs, rhs, rd)), // GT: SLT rhs < lhs
                        _ => {
                            // LE (signed <=): !(rhs < lhs)
                            la64_emit_u32(&mut bytes, la64_3r(0x00024, lhs, rhs, rd));
                            la64_emit_u32(&mut bytes, la64_2ri12(0x009, 1, rd, rd));
                        }
                    }
                }
            }
            24 => {
                // OP_B_IMM26 -> `B offs26` (0x14)
                let pos = bytes.len();
                la64_emit_u32(&mut bytes, verified_la64_encode_b26(0x14, 0));
                let tgt = (pc as isize + decode_simm26(imm)).clamp(0, n as isize) as usize;
                branch_patches.push((pos, pc, tgt, true, 0, 0x14));
            }
            25 | 26 => {
                // OP_CBZ_X (`BEQZ` 0x10) / OP_CBNZ_X (`BNEZ` 0x11)
                let op6 = if op == 25 { 0x10 } else { 0x11 };
                let pos = bytes.len();
                la64_emit_u32(&mut bytes, verified_la64_encode_b21(op6, rd, 0));
                let tgt = (pc as isize + decode_simm19(imm)).clamp(0, n as isize) as usize;
                branch_patches.push((pos, pc, tgt, false, rd, op6));
            }
            27 => {
                // OP_BL_SYM -> `BL 0` (patched via `R_LARCH_B26`)
                la64_emit_u32(&mut bytes, verified_la64_encode_b26(0x15, 0));
            }
            28 => {
                // OP_ADRP_X -> `PCALAU12I rd, 0` (`R_LARCH_PCALA_HI20`)
                la64_emit_u32(&mut bytes, la64_1ri20(0x0D, 0, rd));
            }
            29 => {
                // OP_ADD_PAGEOFF12 -> `ADDI.D rd, rn, 0` (`R_LARCH_PCALA_LO12`)
                la64_emit_u32(&mut bytes, la64_2ri12(0x00B, 0, rn, rd));
            }
            30 => {
                // OP_LDR_PAGEOFF12 -> `LD.D rd, rn, 0` (`R_LARCH_PCALA_LO12`)
                la64_emit_u32(&mut bytes, la64_2ri12(0x0A3, 0, rn, rd));
            }
            49 => {
                // OP_LDRSW_PAGEOFF12 -> `LD.W rd, rn, 0` (`R_LARCH_PCALA_LO12`)
                la64_emit_u32(&mut bytes, la64_2ri12(0x0A2, 0, rn, rd));
            }
            31 => la64_emit_add_sp_offset(&mut bytes, rd, rn, imm as i32, T0),
            32 => {
                let off = imm as i32;
                if (-2048..=2047).contains(&off) {
                    la64_emit_u32(&mut bytes, la64_2ri12(0x0A7, off, SP, rd)); // ST.D rd, $sp, off
                } else {
                    la64_emit_add_sp_offset(&mut bytes, T0, SP, off, T1);
                    la64_emit_u32(&mut bytes, la64_2ri12(0x0A7, 0, T0, rd));
                }
            }
            33 => {
                let off = imm as i32;
                if (-2048..=2047).contains(&off) {
                    la64_emit_u32(&mut bytes, la64_2ri12(0x0A3, off, SP, rd)); // LD.D rd, $sp, off
                } else {
                    la64_emit_add_sp_offset(&mut bytes, T0, SP, off, T1);
                    la64_emit_u32(&mut bytes, la64_2ri12(0x0A3, 0, T0, rd));
                }
            }
            34 => la64_emit_u32(&mut bytes, la64_2ri12(0x0A3, 0, rn, rd)), // LD.D
            35 => la64_emit_u32(&mut bytes, la64_2ri12(0x0A7, 0, rn, rd)), // ST.D
            36 => la64_emit_u32(&mut bytes, la64_2ri12(0x0A0, 0, rn, rd)), // LD.B (signed)
            37 => la64_emit_u32(&mut bytes, la64_2ri12(0x0A4, 0, rn, rd)), // ST.B
            38 => la64_emit_u32(&mut bytes, la64_2ri12(0x00A, 0, rn, rd)), // ADDI.W rd, rn, 0 (`SEXT.W`)
            41 => {
                // BSTRPICK.D rd, rn, 31, 0 (`ZEXT.W`: `(0x003 << 22) | (31 << 16) | (0 << 10) | (rn << 5) | rd`)
                la64_emit_u32(
                    &mut bytes,
                    (0x003 << 22) | (31 << 16) | (((rn as u32) & 0x1F) << 5) | ((rd as u32) & 0x1F),
                );
            }
            42 => la64_emit_u32(&mut bytes, la64_2ri12(0x0A8, 0, rn, rd)), // LD.BU
            43 => la64_emit_u32(&mut bytes, la64_2ri12(0x0A1, 0, rn, rd)), // LD.H
            44 => la64_emit_u32(&mut bytes, la64_2ri12(0x0A9, 0, rn, rd)), // LD.HU
            45 => la64_emit_u32(&mut bytes, la64_2ri12(0x0A5, 0, rn, rd)), // ST.H
            46 => la64_emit_u32(&mut bytes, la64_2ri12(0x0A2, 0, rn, rd)), // LD.W (sign-extends to 64b!)
            47 => la64_emit_u32(&mut bytes, la64_2ri12(0x0AA, 0, rn, rd)), // LD.WU
            48 => la64_emit_u32(&mut bytes, la64_2ri12(0x0A6, 0, rn, rd)), // ST.W
            50 => la64_emit_add_sp_offset(&mut bytes, rd, SP, imm as i32, T0),
            51 => {
                // OP_BLR_REG: `JIRL $ra, rn, 0`
                la64_emit_u32(&mut bytes, (0x13 << 26) | (((rn as u32) & 0x1F) << 5) | (RA as u32));
            }
            52 => la64_emit_u32(&mut bytes, la64_2r(0x00452A, rn, fd)),     // MOVGR2FR.D fd, rn
            53 => la64_emit_u32(&mut bytes, la64_2r(0x00452E, fn_reg, rd)), // MOVFR2GR.D rd, fn
            54 => la64_emit_u32(&mut bytes, la64_2r(0x004529, rn, fd)),     // MOVGR2FR.W fd, rn
            55 => la64_emit_u32(&mut bytes, la64_2r(0x00452D, fn_reg, rd)), // MOVFR2GR.S rd, fn
            56 => la64_emit_u32(&mut bytes, la64_2r(0x004649, fn_reg, fd)), // FCVT.D.S fd, fn
            57 => la64_emit_u32(&mut bytes, la64_2r(0x004646, fn_reg, fd)), // FCVT.S.D fd, fn
            58 => la64_emit_u32(&mut bytes, la64_2r(0x00474A, rn, fd)),     // FFINT.D.L fd, rn ( first MOVGR2FR.D $f24, rn )
            59 => la64_emit_u32(&mut bytes, la64_2r(0x00474E, rn, fd)),     // placeholder fixed right below!
            60 => {
                // FTINTRZ.L.D $f24, fn; MOVFR2GR.D rd, $f24
                la64_emit_u32(&mut bytes, la64_2r(0x0046AA, fn_reg, 24));
                la64_emit_u32(&mut bytes, la64_2r(0x00452E, 24, rd));
            }
            61 => la64_emit_u32(&mut bytes, la64_3r(0x00202, fm, fn_reg, fd)), // FADD.D
            62 => la64_emit_u32(&mut bytes, la64_3r(0x00206, fm, fn_reg, fd)), // FSUB.D
            63 => la64_emit_u32(&mut bytes, la64_3r(0x0020A, fm, fn_reg, fd)), // FMUL.D
            64 => la64_emit_u32(&mut bytes, la64_3r(0x0020E, fm, fn_reg, fd)), // FDIV.D
            65 => {
                // OP_FCMP_D: stage fn_reg -> $f24, fm -> $f25 (`FMOV.D` = `0x004515`)
                la64_emit_u32(&mut bytes, la64_2r(0x004515, fn_reg, 24));
                la64_emit_u32(&mut bytes, la64_2r(0x004515, fm, 25));
            }
            66 => la64_emit_u32(&mut bytes, la64_2r(0x00451A, fn_reg, fd)), // FNEG.D
            67 => la64_emit_u32(&mut bytes, la64_3r(0x0002A, 0, rn, rd)),   // MOV (`OR rd, rn, $zero`)
            _ => la64_emit_u32(&mut bytes, la64_2ri12(0x00D, 0, 0, 0)),
        }

        // Fix op 58 & 59 (`FFINT.D.L` / `FFINT.D.LU` take an FPR source in LoongArch64, so move GPR `rn` -> `$f24` first!)
        if op == 58 || op == 59 {
            let cur_len = bytes.len();
            bytes.truncate(cur_len - 4);
            la64_emit_u32(&mut bytes, la64_2r(0x00452A, rn, 24)); // MOVGR2FR.D $f24, rn
            let ff_op = if op == 58 { 0x00474A } else { 0x00474E };
            la64_emit_u32(&mut bytes, la64_2r(ff_op, 24, fd));
        }
    }

    ir_byte_offsets.push(bytes.len() as u32);

    for (pos, src_pc, tgt_pc, is_b26, rj, op6) in branch_patches {
        let src_byte = ir_byte_offsets[src_pc.min(n)] as i64;
        let tgt_byte = ir_byte_offsets[tgt_pc.min(n)] as i64;
        let word_offs = ((tgt_byte - src_byte) >> 2) as i32;
        let patched = if is_b26 {
            verified_la64_encode_b26(op6, word_offs)
        } else {
            verified_la64_encode_b21(op6, rj, word_offs)
        };
        bytes[pos..pos + 4].copy_from_slice(&patched.to_le_bytes());
    }

    MultiArchEncodedText {
        bytes,
        ir_byte_offsets,
    }
}

// ============================================================================
// 2. RISC-V 64 (`RV64IMAFD` LP64D) 68-Opcode Native Backend
// ============================================================================

/// Map unified `gpu_cc` virtual register `0..=31` to RISC-V 64 LP64D GPR `x0..x31`.
/// (`x5 = t0`, `x6 = t1` reserved exclusively for encoder micro-scratch).
#[inline(always)]
pub const fn vreg_to_rv64_gpr(vreg: u32) -> u8 {
    match vreg & 0x1F {
        31 => 0,       // zero (x0)
        0 => 10,       // a0 (x10)
        1 => 11,       // a1 (x11)
        2 => 12,       // a2 (x12)
        3 => 13,       // a3 (x13)
        4 => 14,       // a4 (x14)
        5 => 15,       // a5 (x15)
        6 => 16,       // a6 (x16)
        7 => 17,       // a7 (x17)
        8 => 28,       // t3 (x28)
        9 => 7,        // t2 (x7)
        10 => 29,      // t4 (x29)
        11 => 30,      // t5 (x30)
        12 => 31,      // t6 (x31)
        13 => 9,       // s1 (x9)
        14 => 18,      // s2 (x18)
        15 => 19,      // s3 (x19)
        16 => 28,      // t3
        17 => 29,      // t4
        18 => 20,      // s4 (x20)
        19 => 20,      // s4 (x20)
        20 => 21,      // s5 (x21)
        21 => 22,      // s6 (x22)
        22 => 23,      // s7 (x23)
        23 => 24,      // s8 (x24)
        24 => 25,      // s9 (x25)
        25 => 26,      // s10 (x26)
        26 => 27,      // s11 (x27)
        27 => 18,      // s2 (x18)
        28 => 19,      // s3 (x19)
        29 => 8,       // s0 / fp (x8)
        30 => 1,       // ra (x1)
        _ => 0,
    }
}

#[inline(always)]
pub const fn vreg_to_rv64_fpr(vf: u32) -> u8 {
    let idx = (vf & 0xF) as u8;
    if idx < 8 {
        10 + idx // fa0..fa7 (f10..f17)
    } else {
        idx - 8 // ft0..ft7 (f0..f7)
    }
}

#[inline(always)]
const fn rv64_r(funct7: u32, rs2: u8, rs1: u8, funct3: u32, rd: u8, opcode: u32) -> u32 {
    (funct7 << 25)
        | (((rs2 as u32) & 0x1F) << 20)
        | (((rs1 as u32) & 0x1F) << 15)
        | ((funct3 & 7) << 12)
        | (((rd as u32) & 0x1F) << 7)
        | (opcode & 0x7F)
}

#[inline(always)]
const fn rv64_i(imm12: i32, rs1: u8, funct3: u32, rd: u8, opcode: u32) -> u32 {
    (((imm12 as u32) & 0xFFF) << 20)
        | (((rs1 as u32) & 0x1F) << 15)
        | ((funct3 & 7) << 12)
        | (((rd as u32) & 0x1F) << 7)
        | (opcode & 0x7F)
}

#[inline(always)]
const fn rv64_s(imm12: i32, rs2: u8, rs1: u8, funct3: u32, opcode: u32) -> u32 {
    let u = (imm12 as u32) & 0xFFF;
    (((u >> 5) & 0x7F) << 25)
        | (((rs2 as u32) & 0x1F) << 20)
        | (((rs1 as u32) & 0x1F) << 15)
        | ((funct3 & 7) << 12)
        | ((u & 0x1F) << 7)
        | (opcode & 0x7F)
}

#[inline(always)]
const fn rv64_u(hi20: u32, rd: u8, opcode: u32) -> u32 {
    ((hi20 & 0xFFFFF) << 12) | (((rd as u32) & 0x1F) << 7) | (opcode & 0x7F)
}

fn rv64_emit_u32(bytes: &mut Vec<u8>, inst: u32) {
    bytes.extend_from_slice(&inst.to_le_bytes());
}

fn rv64_emit_li64(bytes: &mut Vec<u8>, rd: u8, val: u64) {
    if rd == 0 {
        rv64_emit_u32(bytes, rv64_i(0, 0, 0, 0, 0x13)); // NOP (`addi zero, zero, 0`)
        return;
    }
    let sval = val as i64;
    if (-2048..=2047).contains(&sval) {
        rv64_emit_u32(bytes, rv64_i(sval as i32, 0, 0, rd, 0x13)); // ADDI rd, zero, simm12
        return;
    }
    if (-0x8000_0000i64..=0x7FFF_FFFFi64).contains(&sval) {
        let (hi20, lo12) = verified_rv64_split_pcrel_hi20_lo12(sval as i32);
        rv64_emit_u32(bytes, rv64_u(hi20, rd, 0x37)); // LUI rd, hi20
        if lo12 != 0 {
            rv64_emit_u32(bytes, rv64_i(lo12, rd, 0, rd, 0x13)); // ADDIW/ADDI rd, rd, lo12
        }
        return;
    }
    // General 64-bit constant synthesis via recursive upper-half + shift + ADDI
    let lo12 = (((val as u32) & 0xFFF) << 20) as i32 >> 20;
    let upper = (sval.wrapping_sub(lo12 as i64)) >> 12;
    rv64_emit_li64(bytes, rd, upper as u64);
    rv64_emit_u32(bytes, rv64_i(12, rd, 1, rd, 0x13)); // SLLI rd, rd, 12
    if lo12 != 0 {
        rv64_emit_u32(bytes, rv64_i(lo12, rd, 0, rd, 0x13)); // ADDI rd, rd, lo12
    }
}

fn rv64_emit_add_imm(bytes: &mut Vec<u8>, rd: u8, base: u8, offset: i32, scratch: u8) {
    if (-2048..=2047).contains(&offset) {
        rv64_emit_u32(bytes, rv64_i(offset, base, 0, rd, 0x13));
    } else {
        rv64_emit_li64(bytes, scratch, offset as i64 as u64);
        rv64_emit_u32(bytes, rv64_r(0x00, scratch, base, 0, rd, 0x33)); // ADD rd, base, scratch
    }
}

/// Encode unified 68-opcode `gpu_cc` IR into native `RISC-V 64` (`RV64IMAFD` `LP64D`) machine code.
pub fn cpu_encode_riscv64_ir(ir_ops: &[[u32; 4]]) -> MultiArchEncodedText {
    const RA: u8 = 1;
    const SP: u8 = 2;
    const T0: u8 = 5;
    const T1: u8 = 6;
    const FP: u8 = 8;
    // Save ra, fp (s0), s1, s2..s11 = 13 regs -> 112 bytes (16B-aligned!)
    const PROLOGUE_SAVE_BYTES: i32 = 112;
    const SAVED_REGS: [u8; 13] = [8, 1, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];

    let n = ir_ops.len();
    let mut bytes = Vec::with_capacity(n * 8);
    let mut ir_byte_offsets = Vec::with_capacity(n + 1);
    // (byte_pos, branch_pc_ir_idx, target_pc_ir_idx, is_jal, b_funct3, b_rs1)
    let mut branch_patches: Vec<(usize, usize, usize, bool, u8, u8)> = Vec::new();
    let mut last_cmp_lhs: u8 = 0;
    let mut last_cmp_rhs: u8 = 0;

    for (pc, &ir) in ir_ops.iter().enumerate() {
        ir_byte_offsets.push(bytes.len() as u32);
        let [op, regs, imm, aux] = ir;
        let v_rd = regs & 0x1F;
        let v_rn = (regs >> 8) & 0x1F;
        let v_rm = (regs >> 16) & 0x1F;
        let cond = (regs >> 24) & 0xF;

        let rd = vreg_to_rv64_gpr(v_rd);
        let rn = vreg_to_rv64_gpr(v_rn);
        let rm = vreg_to_rv64_gpr(v_rm);

        let fd = vreg_to_rv64_fpr(v_rd);
        let fn_reg = vreg_to_rv64_fpr(v_rn);
        let fm = vreg_to_rv64_fpr(v_rm);

        match op {
            0 => rv64_emit_u32(&mut bytes, rv64_i(0, 0, 0, 0, 0x13)), // NOP
            1 => {
                rv64_emit_u32(&mut bytes, rv64_i(-PROLOGUE_SAVE_BYTES, SP, 0, SP, 0x13));
                for (i, &sr) in SAVED_REGS.iter().enumerate() {
                    rv64_emit_u32(&mut bytes, rv64_s((i as i32) * 8, sr, SP, 3, 0x23)); // SD
                }
            }
            2 => {
                for (i, &sr) in SAVED_REGS.iter().enumerate() {
                    rv64_emit_u32(&mut bytes, rv64_i((i as i32) * 8, SP, 3, sr, 0x03)); // LD
                }
                rv64_emit_u32(&mut bytes, rv64_i(PROLOGUE_SAVE_BYTES, SP, 0, SP, 0x13));
            }
            3 => rv64_emit_u32(&mut bytes, rv64_i(0, SP, 0, FP, 0x13)), // ADDI s0, sp, 0
            4 => {
                if imm > 0 {
                    rv64_emit_add_imm(&mut bytes, SP, SP, -(imm as i32), T0);
                }
            }
            5 => {
                if imm > 0 {
                    rv64_emit_add_imm(&mut bytes, SP, SP, imm as i32, T0);
                }
            }
            6 => rv64_emit_u32(&mut bytes, rv64_i(0, RA, 0, 0, 0x67)), // RET (`jalr zero, ra, 0`)
            7 => {
                let val = ((imm & 0xFFFF) as u64) << ((aux & 3) * 16);
                rv64_emit_li64(&mut bytes, rd, val);
            }
            8 => {
                let shift = (aux & 3) * 16;
                let mask = !(0xFFFFu64 << shift);
                let bits = ((imm & 0xFFFF) as u64) << shift;
                rv64_emit_li64(&mut bytes, T0, mask);
                rv64_emit_u32(&mut bytes, rv64_r(0x00, T0, rd, 7, rd, 0x33)); // AND
                if bits != 0 {
                    rv64_emit_li64(&mut bytes, T0, bits);
                    rv64_emit_u32(&mut bytes, rv64_r(0x00, T0, rd, 6, rd, 0x33)); // OR
                }
            }
            9 => {
                let val = !(((imm & 0xFFFF) as u64) << ((aux & 3) * 16));
                rv64_emit_li64(&mut bytes, rd, val);
            }
            10 => rv64_emit_u32(&mut bytes, rv64_r(0x00, rm, rn, 0, rd, 0x33)), // ADD
            11 => rv64_emit_u32(&mut bytes, rv64_r(0x20, rm, rn, 0, rd, 0x33)), // SUB
            12 => rv64_emit_u32(&mut bytes, rv64_r(0x01, rm, rn, 0, rd, 0x33)), // MUL
            13 => rv64_emit_u32(&mut bytes, rv64_r(0x01, rm, rn, 4, rd, 0x33)), // DIV
            39 => rv64_emit_u32(&mut bytes, rv64_r(0x01, rm, rn, 5, rd, 0x33)), // DIVU
            14 => {
                let ra = vreg_to_rv64_gpr(aux & 0x1F);
                rv64_emit_u32(&mut bytes, rv64_r(0x01, rm, rn, 0, T0, 0x33)); // MUL t0, rn, rm
                rv64_emit_u32(&mut bytes, rv64_r(0x20, T0, ra, 0, rd, 0x33)); // SUB rd, ra, t0
            }
            15 => rv64_emit_u32(&mut bytes, rv64_r(0x00, rm, rn, 7, rd, 0x33)), // AND
            16 => rv64_emit_u32(&mut bytes, rv64_r(0x00, rm, rn, 6, rd, 0x33)), // OR
            17 => rv64_emit_u32(&mut bytes, rv64_r(0x00, rm, rn, 4, rd, 0x33)), // XOR
            18 => rv64_emit_u32(&mut bytes, rv64_r(0x00, rm, rn, 1, rd, 0x33)), // SLL
            19 => rv64_emit_u32(&mut bytes, rv64_r(0x20, rm, rn, 5, rd, 0x33)), // SRA
            40 => rv64_emit_u32(&mut bytes, rv64_r(0x00, rm, rn, 5, rd, 0x33)), // SRL
            20 => {
                rv64_emit_u32(&mut bytes, rv64_i(0, rn, 0, T0, 0x13));
                rv64_emit_u32(&mut bytes, rv64_i(0, rm, 0, T1, 0x13));
                last_cmp_lhs = T0;
                last_cmp_rhs = T1;
            }
            21 => {
                if aux == 1 {
                    // Float compare staged in ft8 (f28) & ft9 (f29) during op 65!
                    match cond {
                        0 => rv64_emit_u32(&mut bytes, rv64_r(0x51, 29, 28, 2, rd, 0x53)), // FEQ.D
                        1 => {
                            // NE (`!(a == b)` — true on NaN too!)
                            rv64_emit_u32(&mut bytes, rv64_r(0x51, 29, 28, 2, rd, 0x53)); // FEQ.D
                            rv64_emit_u32(&mut bytes, rv64_i(1, rd, 4, rd, 0x13));        // XORI rd, rd, 1
                        }
                        3 => rv64_emit_u32(&mut bytes, rv64_r(0x51, 29, 28, 1, rd, 0x53)), // FLT.D (f28 < f29)
                        9 => rv64_emit_u32(&mut bytes, rv64_r(0x51, 29, 28, 0, rd, 0x53)), // FLE.D (f28 <= f29)
                        10 | 2 => rv64_emit_u32(&mut bytes, rv64_r(0x51, 28, 29, 0, rd, 0x53)), // GE: FLE.D f29 <= f28
                        _ => rv64_emit_u32(&mut bytes, rv64_r(0x51, 28, 29, 1, rd, 0x53)), // GT: FLT.D f29 < f28
                    }
                } else {
                    let lhs = last_cmp_lhs;
                    let rhs = last_cmp_rhs;
                    match cond {
                        0 => {
                            rv64_emit_u32(&mut bytes, rv64_r(0x00, rhs, lhs, 4, rd, 0x33)); // XOR
                            rv64_emit_u32(&mut bytes, rv64_i(1, rd, 3, rd, 0x13));          // SEQZ (`sltiu rd, rd, 1`)
                        }
                        1 => {
                            rv64_emit_u32(&mut bytes, rv64_r(0x00, rhs, lhs, 4, rd, 0x33)); // XOR
                            rv64_emit_u32(&mut bytes, rv64_r(0x00, rd, 0, 3, rd, 0x33));    // SNEZ (`sltu rd, zero, rd`)
                        }
                        2 => {
                            rv64_emit_u32(&mut bytes, rv64_r(0x00, rhs, lhs, 3, rd, 0x33)); // SLTU
                            rv64_emit_u32(&mut bytes, rv64_i(1, rd, 4, rd, 0x13));          // XORI 1
                        }
                        3 => rv64_emit_u32(&mut bytes, rv64_r(0x00, rhs, lhs, 3, rd, 0x33)), // SLTU
                        8 => rv64_emit_u32(&mut bytes, rv64_r(0x00, lhs, rhs, 3, rd, 0x33)), // SLTU rhs < lhs
                        9 => {
                            rv64_emit_u32(&mut bytes, rv64_r(0x00, lhs, rhs, 3, rd, 0x33));
                            rv64_emit_u32(&mut bytes, rv64_i(1, rd, 4, rd, 0x13));
                        }
                        10 => {
                            rv64_emit_u32(&mut bytes, rv64_r(0x00, rhs, lhs, 2, rd, 0x33)); // SLT
                            rv64_emit_u32(&mut bytes, rv64_i(1, rd, 4, rd, 0x13));
                        }
                        11 => rv64_emit_u32(&mut bytes, rv64_r(0x00, rhs, lhs, 2, rd, 0x33)), // SLT
                        12 => rv64_emit_u32(&mut bytes, rv64_r(0x00, lhs, rhs, 2, rd, 0x33)), // SLT rhs < lhs
                        _ => {
                            rv64_emit_u32(&mut bytes, rv64_r(0x00, lhs, rhs, 2, rd, 0x33));
                            rv64_emit_u32(&mut bytes, rv64_i(1, rd, 4, rd, 0x13));
                        }
                    }
                }
            }
            24 => {
                // OP_B_IMM26 -> `JAL zero, offset`
                let pos = bytes.len();
                rv64_emit_u32(&mut bytes, verified_rv64_encode_jal(0, 0));
                let tgt = (pc as isize + decode_simm26(imm)).clamp(0, n as isize) as usize;
                branch_patches.push((pos, pc, tgt, true, 0, 0));
            }
            25 | 26 => {
                // OP_CBZ_X (`BEQ rd, zero`) / OP_CBNZ_X (`BNE rd, zero`)
                // Note: if displacement exceeds B-type +-4KiB, emit inverted `BNE/BEQ +8; JAL zero, tgt` (always 8B, +-1MiB reach!)
                let inv_f3: u8 = if op == 25 { 1 } else { 0 }; // inverted: BNE (+8) for CBZ, BEQ (+8) for CBNZ
                rv64_emit_u32(&mut bytes, verified_rv64_encode_btype(inv_f3, rd, 0, 8));
                let pos = bytes.len();
                rv64_emit_u32(&mut bytes, verified_rv64_encode_jal(0, 0));
                let tgt = (pc as isize + decode_simm19(imm)).clamp(0, n as isize) as usize;
                // Note: `pos` is 4 bytes after `ir_byte_offsets[pc]`, handled via exact `pos` in Pass 2!
                branch_patches.push((pos, pc, tgt, true, 1, 0));
            }
            27 => {
                // OP_BL_SYM -> `AUIPC ra, 0; JALR ra, ra, 0` (`R_RISCV_CALL_PLT` at `AUIPC`!)
                rv64_emit_u32(&mut bytes, rv64_u(0, RA, 0x17));
                rv64_emit_u32(&mut bytes, rv64_i(0, RA, 0, RA, 0x67));
            }
            28 => {
                // OP_ADRP_X -> `AUIPC rd, 0` (`R_RISCV_PCREL_HI20`)
                rv64_emit_u32(&mut bytes, rv64_u(0, rd, 0x17));
            }
            29 => {
                // OP_ADD_PAGEOFF12 -> `ADDI rd, rn, 0` (`R_RISCV_PCREL_LO12_I`)
                rv64_emit_u32(&mut bytes, rv64_i(0, rn, 0, rd, 0x13));
            }
            30 => {
                // OP_LDR_PAGEOFF12 -> `LD rd, 0(rn)` (`R_RISCV_PCREL_LO12_I`)
                rv64_emit_u32(&mut bytes, rv64_i(0, rn, 3, rd, 0x03));
            }
            49 => {
                // OP_LDRSW_PAGEOFF12 -> `LW rd, 0(rn)` (`R_RISCV_PCREL_LO12_I`)
                rv64_emit_u32(&mut bytes, rv64_i(0, rn, 2, rd, 0x03));
            }
            31 => rv64_emit_add_imm(&mut bytes, rd, rn, imm as i32, T0),
            32 => {
                let off = imm as i32;
                if (-2048..=2047).contains(&off) {
                    rv64_emit_u32(&mut bytes, rv64_s(off, rd, SP, 3, 0x23)); // SD rd, off(sp)
                } else {
                    rv64_emit_add_imm(&mut bytes, T0, SP, off, T1);
                    rv64_emit_u32(&mut bytes, rv64_s(0, rd, T0, 3, 0x23));
                }
            }
            33 => {
                let off = imm as i32;
                if (-2048..=2047).contains(&off) {
                    rv64_emit_u32(&mut bytes, rv64_i(off, SP, 3, rd, 0x03)); // LD rd, off(sp)
                } else {
                    rv64_emit_add_imm(&mut bytes, T0, SP, off, T1);
                    rv64_emit_u32(&mut bytes, rv64_i(0, T0, 3, rd, 0x03));
                }
            }
            34 => rv64_emit_u32(&mut bytes, rv64_i(0, rn, 3, rd, 0x03)), // LD
            35 => rv64_emit_u32(&mut bytes, rv64_s(0, rd, rn, 3, 0x23)), // SD
            36 => rv64_emit_u32(&mut bytes, rv64_i(0, rn, 0, rd, 0x03)), // LB
            37 => rv64_emit_u32(&mut bytes, rv64_s(0, rd, rn, 0, 0x23)), // SB
            38 => rv64_emit_u32(&mut bytes, rv64_i(0, rn, 0, rd, 0x1B)), // ADDIW rd, rn, 0 (`SEXT.W`)
            41 => {
                // `ZEXT.W`: SLLI rd, rn, 32; SRLI rd, rd, 32
                rv64_emit_u32(&mut bytes, rv64_i(32, rn, 1, rd, 0x13));
                rv64_emit_u32(&mut bytes, rv64_i(32, rd, 5, rd, 0x13));
            }
            42 => rv64_emit_u32(&mut bytes, rv64_i(0, rn, 4, rd, 0x03)), // LBU
            43 => rv64_emit_u32(&mut bytes, rv64_i(0, rn, 1, rd, 0x03)), // LH
            44 => rv64_emit_u32(&mut bytes, rv64_i(0, rn, 5, rd, 0x03)), // LHU
            45 => rv64_emit_u32(&mut bytes, rv64_s(0, rd, rn, 1, 0x23)), // SH
            46 => rv64_emit_u32(&mut bytes, rv64_i(0, rn, 2, rd, 0x03)), // LW
            47 => rv64_emit_u32(&mut bytes, rv64_i(0, rn, 6, rd, 0x03)), // LWU
            48 => rv64_emit_u32(&mut bytes, rv64_s(0, rd, rn, 2, 0x23)), // SW
            50 => rv64_emit_add_imm(&mut bytes, rd, SP, imm as i32, T0),
            51 => rv64_emit_u32(&mut bytes, rv64_i(0, rn, 0, RA, 0x67)), // JALR ra, rn, 0
            52 => rv64_emit_u32(&mut bytes, rv64_r(0x79, 0, rn, 0, fd, 0x53)),     // FMV.D.X fd, rn
            53 => rv64_emit_u32(&mut bytes, rv64_r(0x71, 0, fn_reg, 0, rd, 0x53)), // FMV.X.D rd, fn
            54 => rv64_emit_u32(&mut bytes, rv64_r(0x78, 0, rn, 0, fd, 0x53)),     // FMV.W.X fd, rn
            55 => rv64_emit_u32(&mut bytes, rv64_r(0x70, 0, fn_reg, 0, rd, 0x53)), // FMV.X.W rd, fn
            56 => rv64_emit_u32(&mut bytes, rv64_r(0x21, 0, fn_reg, 7, fd, 0x53)), // FCVT.D.S fd, fn
            57 => rv64_emit_u32(&mut bytes, rv64_r(0x20, 1, fn_reg, 7, fd, 0x53)), // FCVT.S.D fd, fn
            58 => rv64_emit_u32(&mut bytes, rv64_r(0x69, 2, rn, 7, fd, 0x53)),     // FCVT.D.L fd, rn
            59 => rv64_emit_u32(&mut bytes, rv64_r(0x69, 3, rn, 7, fd, 0x53)),     // FCVT.D.LU fd, rn
            60 => rv64_emit_u32(&mut bytes, rv64_r(0x61, 2, fn_reg, 1, rd, 0x53)), // FCVT.L.D rd, fn, rtz
            61 => rv64_emit_u32(&mut bytes, rv64_r(0x01, fm, fn_reg, 7, fd, 0x53)), // FADD.D
            62 => rv64_emit_u32(&mut bytes, rv64_r(0x05, fm, fn_reg, 7, fd, 0x53)), // FSUB.D
            63 => rv64_emit_u32(&mut bytes, rv64_r(0x09, fm, fn_reg, 7, fd, 0x53)), // FMUL.D
            64 => rv64_emit_u32(&mut bytes, rv64_r(0x0D, fm, fn_reg, 7, fd, 0x53)), // FDIV.D
            65 => {
                // Stage fn_reg -> ft8 (f28), fm -> ft9 (f29) via `FSGNJ.D` (`f7=0x11, f3=0`)
                rv64_emit_u32(&mut bytes, rv64_r(0x11, fn_reg, fn_reg, 0, 28, 0x53));
                rv64_emit_u32(&mut bytes, rv64_r(0x11, fm, fm, 0, 29, 0x53));
            }
            66 => rv64_emit_u32(&mut bytes, rv64_r(0x11, fn_reg, fn_reg, 1, fd, 0x53)), // FSGNJN.D (`FNEG.D`)
            67 => rv64_emit_u32(&mut bytes, rv64_i(0, rn, 0, rd, 0x13)),                // MV (`addi rd, rn, 0`)
            _ => rv64_emit_u32(&mut bytes, rv64_i(0, 0, 0, 0, 0x13)),
        }
    }

    ir_byte_offsets.push(bytes.len() as u32);

    for (pos, _src_pc, tgt_pc, _is_jal, _b_f3, _b_rs1) in branch_patches {
        let src_byte = pos as i64;
        let tgt_byte = ir_byte_offsets[tgt_pc.min(n)] as i64;
        let byte_offs = (tgt_byte - src_byte) as i32;
        let patched = verified_rv64_encode_jal(0, byte_offs);
        bytes[pos..pos + 4].copy_from_slice(&patched.to_le_bytes());
    }

    MultiArchEncodedText {
        bytes,
        ir_byte_offsets,
    }
}

// ============================================================================
// 3. Pure-Rust Standard `ELF64` (`ET_REL = 1`) Object Serializer
// ============================================================================

#[inline(always)]
fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

/// Serialize `.text`, `.rodata`, `.data`, `.rela.text`, `.symtab`, `.strtab`, and `.shstrtab`
/// into a standard 64-bit little-endian `ELF64` relocatable object (`.o`) for `LoongArch64` or `RISC-V 64`.
pub fn serialize_elf64_relocatable_object(
    isa: ElfTargetIsa,
    text: &[u8],
    rodata: &[u8],
    data: &[u8],
    symbols: &[ElfSymbolSpec],
    relocs: &[ElfRelocSpec],
) -> Vec<u8> {
    let (e_machine, e_flags) = match isa {
        ElfTargetIsa::LoongArch64 => (EM_LOONGARCH, EF_LARCH_ABI_LP64D),
        ElfTargetIsa::Riscv64 => (EM_RISCV, EF_RISCV_FLOAT_ABI_DOUBLE),
    };

    // Sections:
    // 0: NULL
    // 1: .text
    // 2: .rodata
    // 3: .data
    // 4: .symtab
    // 5: .strtab
    // 6: .rela.text
    // 7: .shstrtab
    let shstrtab: &[u8] = b"\0.text\0.rodata\0.data\0.symtab\0.strtab\0.rela.text\0.shstrtab\0";

    // Build `.strtab` + `.symtab` (ELF rule: all STB_LOCAL symbols MUST precede all STB_GLOBAL symbols!)
    let mut strtab = vec![0u8];
    let mut push_str = |s: &str| -> u32 {
        if s.is_empty() {
            return 0;
        }
        let off = strtab.len() as u32;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };

    #[derive(Clone)]
    struct RawSym {
        name: String,
        st_name: u32,
        st_info: u8,
        st_shndx: u16,
        st_value: u64,
        st_size: u64,
    }

    let mut local_syms: Vec<RawSym> = vec![
        // 0: STN_UNDEF
        RawSym {
            name: String::new(),
            st_name: 0,
            st_info: 0,
            st_shndx: 0,
            st_value: 0,
            st_size: 0,
        },
        // Section symbols for .text (1), .rodata (2), .data (3)
        RawSym {
            name: ".text".to_string(),
            st_name: 0,
            st_info: 3, // STB_LOCAL(0) | STT_SECTION(3)
            st_shndx: 1,
            st_value: 0,
            st_size: 0,
        },
        RawSym {
            name: ".rodata".to_string(),
            st_name: 0,
            st_info: 3,
            st_shndx: 2,
            st_value: 0,
            st_size: 0,
        },
        RawSym {
            name: ".data".to_string(),
            st_name: 0,
            st_info: 3,
            st_shndx: 3,
            st_value: 0,
            st_size: 0,
        },
    ];
    let mut global_syms: Vec<RawSym> = Vec::new();

    for sym in symbols {
        let st_type = if sym.section_idx == 0 || (sym.section_idx == 1 && !sym.is_func) {
            0u8 // STT_NOTYPE for extern undef & local .Lpcrel_hi code labels
        } else if sym.is_func {
            2u8 // STT_FUNC
        } else {
            1u8 // STT_OBJECT
        };
        let bind = if sym.is_global || sym.section_idx == 0 {
            1u8 // STB_GLOBAL
        } else {
            0u8 // STB_LOCAL
        };
        let st_name = push_str(&sym.name);
        let rs = RawSym {
            name: sym.name.clone(),
            st_name,
            st_info: (bind << 4) | st_type,
            st_shndx: sym.section_idx,
            st_value: sym.value,
            st_size: sym.size,
        };
        if bind == 0 {
            local_syms.push(rs);
        } else {
            global_syms.push(rs);
        }
    }

    // Ensure every relocation target symbol exists in `symtab`
    for rel in relocs {
        let exists = local_syms.iter().any(|s| s.name == rel.sym_name)
            || global_syms.iter().any(|s| s.name == rel.sym_name);
        if !exists {
            let st_name = push_str(&rel.sym_name);
            global_syms.push(RawSym {
                name: rel.sym_name.clone(),
                st_name,
                st_info: 1 << 4, // STB_GLOBAL | STT_NOTYPE
                st_shndx: 0,     // SHN_UNDEF
                st_value: 0,
                st_size: 0,
            });
        }
    }

    let first_global_idx = local_syms.len() as u32;
    let mut all_syms = local_syms;
    all_syms.extend(global_syms);

    let find_sym_idx = |nm: &str| -> u32 {
        all_syms
            .iter()
            .position(|s| s.name == nm)
            .unwrap_or(0) as u32
    };

    let mut symtab_bytes = Vec::with_capacity(all_syms.len() * 24);
    for s in &all_syms {
        symtab_bytes.extend_from_slice(&s.st_name.to_le_bytes());
        symtab_bytes.push(s.st_info);
        symtab_bytes.push(0); // st_other
        symtab_bytes.extend_from_slice(&s.st_shndx.to_le_bytes());
        symtab_bytes.extend_from_slice(&s.st_value.to_le_bytes());
        symtab_bytes.extend_from_slice(&s.st_size.to_le_bytes());
    }

    let mut rela_bytes = Vec::with_capacity(relocs.len() * 24);
    for r in relocs {
        let sym_idx = find_sym_idx(&r.sym_name) as u64;
        let r_info = (sym_idx << 32) | (r.r_type as u64);
        rela_bytes.extend_from_slice(&r.offset.to_le_bytes());
        rela_bytes.extend_from_slice(&r_info.to_le_bytes());
        rela_bytes.extend_from_slice(&r.addend.to_le_bytes());
    }

    let mut out = Vec::with_capacity(4096 + text.len() + rodata.len() + data.len());
    // 64-byte ELF64 header placeholder
    out.resize(64, 0);

    let push_section = |buf: &mut Vec<u8>, payload: &[u8], align: usize| -> (u64, u64) {
        let aligned = align_up(buf.len(), align.max(1));
        buf.resize(aligned, 0);
        let off = buf.len() as u64;
        buf.extend_from_slice(payload);
        (off, payload.len() as u64)
    };

    let (text_off, text_sz) = push_section(&mut out, text, 16);
    let (ro_off, ro_sz) = push_section(&mut out, rodata, 16);
    let (data_off, data_sz) = push_section(&mut out, data, 16);
    let (sym_off, sym_sz) = push_section(&mut out, &symtab_bytes, 8);
    let (str_off, str_sz) = push_section(&mut out, &strtab, 1);
    let (rela_off, rela_sz) = push_section(&mut out, &rela_bytes, 8);
    let (shstr_off, shstr_sz) = push_section(&mut out, shstrtab, 1);

    let shoff_aligned = align_up(out.len(), 8);
    out.resize(shoff_aligned, 0);
    let e_shoff = out.len() as u64;

    let write_shdr = |buf: &mut Vec<u8>,
                      sh_name: u32,
                      sh_type: u32,
                      sh_flags: u64,
                      sh_offset: u64,
                      sh_size: u64,
                      sh_link: u32,
                      sh_info: u32,
                      sh_addralign: u64,
                      sh_entsize: u64| {
        buf.extend_from_slice(&sh_name.to_le_bytes());
        buf.extend_from_slice(&sh_type.to_le_bytes());
        buf.extend_from_slice(&sh_flags.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes()); // sh_addr
        buf.extend_from_slice(&sh_offset.to_le_bytes());
        buf.extend_from_slice(&sh_size.to_le_bytes());
        buf.extend_from_slice(&sh_link.to_le_bytes());
        buf.extend_from_slice(&sh_info.to_le_bytes());
        buf.extend_from_slice(&sh_addralign.to_le_bytes());
        buf.extend_from_slice(&sh_entsize.to_le_bytes());
    };

    // 0: SHT_NULL
    write_shdr(&mut out, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    // 1: .text (`SHF_ALLOC | SHF_EXECINSTR = 0x6`)
    write_shdr(&mut out, 1, 1, 0x6, text_off, text_sz, 0, 0, 16, 0);
    // 2: .rodata (`SHF_ALLOC = 0x2`)
    write_shdr(&mut out, 7, 1, 0x2, ro_off, ro_sz, 0, 0, 16, 0);
    // 3: .data (`SHF_ALLOC | SHF_WRITE = 0x3`)
    write_shdr(&mut out, 15, 1, 0x3, data_off, data_sz, 0, 0, 16, 0);
    // 4: .symtab (`SHT_SYMTAB = 2`, link = 5 (.strtab), info = first_global_idx)
    write_shdr(&mut out, 21, 2, 0, sym_off, sym_sz, 5, first_global_idx, 8, 24);
    // 5: .strtab (`SHT_STRTAB = 3`)
    write_shdr(&mut out, 29, 3, 0, str_off, str_sz, 0, 0, 1, 0);
    // 6: .rela.text (`SHT_RELA = 4`, `SHF_INFO_LINK = 0x40`, link = 4 (.symtab), info = 1 (.text))
    write_shdr(&mut out, 37, 4, 0x40, rela_off, rela_sz, 4, 1, 8, 24);
    // 7: .shstrtab (`SHT_STRTAB = 3`)
    write_shdr(&mut out, 48, 3, 0, shstr_off, shstr_sz, 0, 0, 1, 0);

    // Populate 64-byte ELF64 header
    let mut hdr = [0u8; 64];
    hdr[0..4].copy_from_slice(b"\x7FELF");
    hdr[4] = 2; // ELFCLASS64
    hdr[5] = 1; // ELFDATA2LSB
    hdr[6] = 1; // EV_CURRENT
    hdr[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    hdr[18..20].copy_from_slice(&e_machine.to_le_bytes());
    hdr[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    hdr[40..48].copy_from_slice(&e_shoff.to_le_bytes());
    hdr[48..52].copy_from_slice(&e_flags.to_le_bytes());
    hdr[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    hdr[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    hdr[60..62].copy_from_slice(&8u16.to_le_bytes());  // e_shnum
    hdr[62..64].copy_from_slice(&7u16.to_le_bytes());  // e_shstrndx
    out[0..64].copy_from_slice(&hdr);
    out
}
