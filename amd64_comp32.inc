#define NO_ADSZ16(...) if (unlikely(adsz16)) { THROW(EX_GP, 0); } else { __VA_ARGS__ }

static inline bool modsib_comp32(CPUAMD64 *cpu, int adsz32, int rex, int mod, int rm, uword *addr, int adsz16)
{
	NO_ADSZ16();
	if (rm == 4) {
		u8 sib;
		TRY(fetch8(cpu, &sib));
		int b = sib & 7;
		if (rex & REX_B) b |= 8;
		if (b == 5 && mod == 0) {
			u32 addr32;
			TRY(fetch32(cpu, &addr32));
			*addr = (s64) (s32) addr32; //???
		} else {
			*addr = REGi(b);
		}
		int i = (sib >> 3) & 7;
		if (rex & REX_X) i |= 8;
		if (i != 4) {
			*addr += REGi(i) << (sib >> 6);
		}
	} else if (rm == 5 && mod == 0) {
		u32 addr32;
		TRY(fetch32(cpu, &addr32));
		*addr = addr32;
	} else {
		if (rex & REX_B) rm |= 8;
		*addr = REGi(rm);
	}
	if (mod == 1) {
		u8 imm8;
		TRY(fetch8(cpu, &imm8));
		*addr += (s64) (s8) imm8;
	} else if (mod == 2) {
		u32 imm32;
		TRY(fetch32(cpu, &imm32));
		*addr += (s64) (s32) imm32;
	}
	if (adsz32)
		*addr = *addr & 0xffffffff;
	return true;
}

#define GEN___GE_helper_comp32(BIT) \
static bool IRAM_ATTR __GE_helper ## BIT ## _comp32 \
(CPUAMD64 *cpu, int adsz32, int rex, int curr_seg, int *reg, u ## BIT *opr, int adsz16) \
{ \
	uword addr; \
	OptAddr meml; \
	u8 modrm; \
	TRY(fetch8(cpu, &modrm)); \
	*reg = (modrm >> 3) & 7; \
	if (rex & REX_R) *reg |= 8; \
	int mod = modrm >> 6; \
	int rm = modrm & 7; \
	if (mod == 3) { \
		if (rex & REX_B) rm |= 8; \
		*opr = lreg ## BIT(rm); \
	} else { \
		TRY(modsib_comp32(cpu, adsz32, rex, mod, rm, &addr, adsz16)); \
		TRY(translate ## BIT(cpu, &meml, 1, curr_seg, addr)); \
		*opr = laddr ## BIT(&meml); \
	} \
	return true; \
}
GEN___GE_helper_comp32(8)
GEN___GE_helper_comp32(16)
GEN___GE_helper_comp32(32)
GEN___GE_helper_comp32(64)

#undef PlusRegv_
#define PlusRegv_ PlusRegv
#undef Ev_
#define Ev_ Ev
#undef PUSHb
#define PUSHb(a, la, sa) \
	OptAddr meml1; \
	uword sp = lreg32(4); \
	uword val = sext8(la(a)); \
	if (unlikely(opsz16)) { \
		TRY(translate16(cpu, &meml1, 2, -1, (sp - 2))); \
		set_sp(sp - 2); \
		saddr16(&meml1, val); \
	} else { \
		TRY(translate32(cpu, &meml1, 2, -1, (sp - 4))); \
		set_sp(sp - 4); \
		saddr32(&meml1, val); \
	}

#undef PUSHw
#define PUSHw(a, la, sa) \
	OptAddr meml1; \
	uword sp = lreg32(4); \
	uword val = sext16(la(a)); \
	TRY(translate16(cpu, &meml1, 2, -1, (sp - 2))); \
	set_sp(sp - 2); \
	saddr16(&meml1, val);

#undef PUSHd
#define PUSHd(a, la, sa) \
	OptAddr meml1; \
	uword sp = lreg32(4); \
	uword val = sext32(la(a)); \
	TRY(translate32(cpu, &meml1, 2, -1, (sp - 4))); \
	set_sp(sp - 4); \
	saddr32(&meml1, val);

#undef PUSHq
#define PUSHq(a, la, sa) assert(false);

#undef POPRegw
#define POPRegw(a, la, sa) \
	OptAddr meml1; \
	uword sp = lreg32(4); \
	TRY(translate16(cpu, &meml1, 1, -1, sp)); \
	u16 src = laddr16(&meml1); \
	set_sp(sp + 2); \
	sa(a, src);

#define POPRegd(a, la, sa) \
	OptAddr meml1; \
	uword sp = lreg32(4); \
	TRY(translate32(cpu, &meml1, 1, -1, sp)); \
	u64 src = laddr32(&meml1); \
	set_sp(sp + 4); \
	sa(a, src);

#undef POPRegq
#define POPRegq(a, la, sa) assert(false);

#undef POP_helper
#define POP_helper(BIT) \
	OptAddr meml1; \
	TRY(fetch8(cpu, &modrm)); \
	int mod = modrm >> 6; \
	int rm = modrm & 7; \
	uword sp = lreg32(4); \
	TRY(translate ## BIT(cpu, &meml1, 1, -1, sp)); \
	u ## BIT src = laddr ## BIT(&meml1); \
	set_sp(sp + BIT / 8); \
	if (mod == 3) { \
		sreg ## BIT(rm, src); \
	} else { \
		if (!modsib(cpu, adsz32, rex, mod, rm, &addr) || \
		    !translate ## BIT(cpu, &meml, 2, curr_seg, addr)) { \
			set_sp(sp); \
			return false; \
		} \
		saddr ## BIT(&meml, src); \
	}

#undef POP
#define POP() if (unlikely(opsz16)) { POP_helper(16) } else { POP_helper(32) }

#undef PUSHF
#define PUSHF() \
	if (unlikely(opsz16)) { \
		uword sp = lreg32(4); \
		TRY(translate16(cpu, &meml, 2, -1, (sp - 2))); \
		refresh_flags(cpu); \
		cpu->cc.mask = 0; \
		set_sp(sp - 2); \
		saddr16(&meml, cpu->flags & ~(RF | VM)); \
	} else { \
		uword sp = lreg32(4); \
		TRY(translate32(cpu, &meml, 2, -1, (sp - 4))); \
		refresh_flags(cpu); \
		cpu->cc.mask = 0; \
		set_sp(sp - 4); \
		saddr32(&meml, cpu->flags & ~(RF | VM)); \
	}

#undef POPF
#define POPF() \
	uword mask = VM; \
	if (cpu->cpl > 0) mask |= IOPL; \
	if (get_IOPL(cpu) < cpu->cpl) mask |= IF; \
	if (unlikely(opsz16)) { \
		uword sp = lreg32(4); \
		TRY(translate16(cpu, &meml, 1, -1, sp)); \
		set_sp(sp + 2); \
		cpu->flags = (cpu->flags & (0xffff0000 | mask)) | (laddr16(&meml) & ~mask); \
	} else { \
		uword sp = lreg32(4); \
		TRY(translate32(cpu, &meml, 1, -1, sp)); \
		set_sp(sp + 4); \
		cpu->flags = (cpu->flags & mask) | (laddr32(&meml) & ~mask); \
	} \
	cpu->flags &= EFLAGS_MASK; \
	cpu->flags |= 0x2; \
	cpu->cc.mask = 0; \
	if (cpu->intr && (cpu->flags & IF)) return true;

#undef PUSHSeg
#undef PUSH_FS
#undef PUSH_GS
#define PUSHSeg(seg) \
	if (unlikely(opsz16)) { \
		uword sp = lreg32(4); \
		TRY(translate16(cpu, &meml, 2, -1, (sp - 2))); \
		set_sp(sp - 2); \
		saddr16(&meml, lseg(seg)); \
	} else { \
		uword sp = lreg32(4); \
		TRY(translate16(cpu, &meml, 2, -1, (sp - 4))); \
		set_sp(sp - 4); \
		saddr16(&meml, lseg(seg)); \
	}
#define PUSH_FS() PUSHSeg(SEG_FS)
#define PUSH_GS() PUSHSeg(SEG_GS)

#undef POPSeg
#undef POP_FS
#undef POP_GS
#define POPSeg(seg) \
	if (unlikely(opsz16)) { \
		uword sp = lreg32(4); \
		TRY(translate16(cpu, &meml, 1, -1, sp)); \
		TRY(set_seg(cpu, seg, laddr16(&meml))); \
		set_sp(sp + 2); \
	} else { \
		uword sp = lreg32(4); \
		TRY(translate16(cpu, &meml, 1, -1, sp)); \
		TRY(set_seg(cpu, seg, laddr16(&meml))); \
		set_sp(sp + 4); \
	}
#define POP_FS() POPSeg(SEG_FS)
#define POP_GS() POPSeg(SEG_GS)

#undef CALLd
#define CALLd(i, li, _) \
	sword d = sext32(li(i)); \
	uword sp = lreg32(4); \
	TRY(translate32(cpu, &meml, 2, -1, (sp - 4))); \
	set_sp(sp - 4); \
	saddr32(&meml, cpu->next_ip); \
	cpu->next_ip += d;

#undef Eq
#define Eq(...) E_helper(32, q, __VA_ARGS__)
#undef CALLABSq
#define CALLABSq(i, li, _) \
	uword nip = li(i); \
	uword sp = lreg32(4); \
	TRY(translate32(cpu, &meml, 2, -1, (sp - 4))); \
	set_sp(sp - 4); \
	saddr32(&meml, cpu->next_ip); \
	cpu->next_ip = nip;

#undef RETw
#define RETw(i, li, _) \
	if (unlikely(opsz16)) { \
		uword sp = lreg32(4); \
		TRY(translate16(cpu, &meml, 1, -1, sp)); \
		set_sp(sp + 2 + li(i)); \
		cpu->next_ip = laddr16(&meml); \
	} else { \
		uword sp = lreg32(4); \
		TRY(translate32(cpu, &meml, 1, -1, sp)); \
		set_sp(sp + 4 + li(i)); \
		cpu->next_ip = laddr32(&meml); \
	}

#undef LEAVE
#define LEAVE() \
	uword sp = lreg32(5); \
	if (unlikely(opsz16)) { \
		TRY(translate16(cpu, &meml, 1, -1, sp)); \
		set_sp(sp + 2); \
		sreg16(5, laddr16(&meml)); \
	} else { \
		TRY(translate32(cpu, &meml, 1, SEG_SS, sp)); \
		set_sp(sp + 4); \
		sreg32(5, laddr32(&meml)); \
	}

#undef INT
#define INT(i, li, _) \
	/*dolog("int %02x %08x %04x:%08x\n", li(i), REGi[0], SEGi(SEG_CS), cpu->ip);*/ \
	uword oldip = cpu->ip; \
	cpu->ip = cpu->next_ip; \
	if (!call_isr(cpu, li(i), false, 0)) { \
		cpu->ip = oldip; \
		return false; \
	} \
	return true;

static void __sysenter(CPUAMD64 *cpu, int pl, int cs, bool comp32)
{
	cpu->seg[SEG_CS].sel = (cs & 0xfffc) | pl;
	cpu->cpl = pl;
	cpu->seg[SEG_SS].sel = ((cs + 8) & 0xfffc) | pl;
	if (comp32 != cpu->comp32) {
		cpu->comp32 = comp32;
		cpu->comp32_sw = true;
	}
}

#define SYSENTER() \
	if (rex) THROW0(EX_UD); \
	if ((cpu->sysenter.cs & ~0x3) == 0) THROW(EX_GP, 0); \
	cpu->flags &= ~(VM | IF); \
	__sysenter(cpu, 0, cpu->sysenter.cs, false); \
	REGi(4) = cpu->sysenter.esp; \
	cpu->next_ip = cpu->sysenter.eip; \
	return true;

#define SYSEXIT() \
	if (rex) THROW0(EX_UD); \
	if ((cpu->sysenter.cs & ~0x3) == 0 || cpu->cpl) THROW(EX_GP, 0); \
	__sysenter(cpu, 3, cpu->sysenter.cs + 16, true); \
	REGi(4) = REGi(1); \
	cpu->next_ip = REGi(2); \
	return true;

#define PUSHA_helper(BIT, BYTE) \
	uword sp = lreg32(4); \
	OptAddr meml1, meml2, meml3, meml4; \
	OptAddr meml5, meml6, meml7, meml8; \
	TRY(translate ## BIT(cpu, &meml1, 2, SEG_SS, (sp - BYTE * 1))); \
	TRY(translate ## BIT(cpu, &meml2, 2, SEG_SS, (sp - BYTE * 2))); \
	TRY(translate ## BIT(cpu, &meml3, 2, SEG_SS, (sp - BYTE * 3))); \
	TRY(translate ## BIT(cpu, &meml4, 2, SEG_SS, (sp - BYTE * 4))); \
	TRY(translate ## BIT(cpu, &meml5, 2, SEG_SS, (sp - BYTE * 5))); \
	TRY(translate ## BIT(cpu, &meml6, 2, SEG_SS, (sp - BYTE * 6))); \
	TRY(translate ## BIT(cpu, &meml7, 2, SEG_SS, (sp - BYTE * 7))); \
	TRY(translate ## BIT(cpu, &meml8, 2, SEG_SS, (sp - BYTE * 8))); \
	saddr ## BIT(&meml1, lreg ## BIT(0)); \
	saddr ## BIT(&meml2, lreg ## BIT(1)); \
	saddr ## BIT(&meml3, lreg ## BIT(2)); \
	saddr ## BIT(&meml4, lreg ## BIT(3)); \
	saddr ## BIT(&meml5, sp); \
	saddr ## BIT(&meml6, lreg ## BIT(5)); \
	saddr ## BIT(&meml7, lreg ## BIT(6)); \
	saddr ## BIT(&meml8, lreg ## BIT(7)); \
	set_sp(sp - BYTE * 8);
#define PUSHA() PUSHA_helper(32, 4)

#define POPA_helper(BIT, BYTE) \
	uword sp = lreg32(4); \
	OptAddr meml1, meml2, meml3, meml4; \
	OptAddr meml5, meml6, meml7; \
	TRY(translate ## BIT(cpu, &meml1, 1, SEG_SS, (sp + BYTE * 0))); \
	TRY(translate ## BIT(cpu, &meml2, 1, SEG_SS, (sp + BYTE * 1))); \
	TRY(translate ## BIT(cpu, &meml3, 1, SEG_SS, (sp + BYTE * 2))); \
	TRY(translate ## BIT(cpu, &meml4, 1, SEG_SS, (sp + BYTE * 4))); \
	TRY(translate ## BIT(cpu, &meml5, 1, SEG_SS, (sp + BYTE * 5))); \
	TRY(translate ## BIT(cpu, &meml6, 1, SEG_SS, (sp + BYTE * 6))); \
	TRY(translate ## BIT(cpu, &meml7, 1, SEG_SS, (sp + BYTE * 7))); \
	sreg ## BIT(7, laddr ## BIT(&meml1)); \
	sreg ## BIT(6, laddr ## BIT(&meml2)); \
	sreg ## BIT(5, laddr ## BIT(&meml3)); \
	sreg ## BIT(3, laddr ## BIT(&meml4)); \
	sreg ## BIT(2, laddr ## BIT(&meml5)); \
	sreg ## BIT(1, laddr ## BIT(&meml6)); \
	sreg ## BIT(0, laddr ## BIT(&meml7)); \
	set_sp(sp + BYTE * 8);
#define POPA() POPA_helper(32, 4)

#undef JCXZb
#undef LOOPb
#undef LOOPEb
#undef LOOPNEb
#define JCXZb(i, li, _) JCXZb_(16, i, li, _)
#define LOOPb(i, li, _) LOOPb_(16, 1, i, li, _)
#define LOOPEb(i, li, _) LOOPb_(16, get_ZF(cpu), i, li, _)
#define LOOPNEb(i, li, _) LOOPb_(16, !get_ZF(cpu), i, li, _)

#undef STOSb
#undef LODSb
#undef SCASb
#undef MOVSb
#undef CMPSb
#undef STOS
#undef LODS
#undef SCAS
#undef MOVS
#undef CMPS
#define STOSb() NO_ADSZ16(STOS_helper(8))
#define LODSb() NO_ADSZ16(LODS_helper(8))
#define SCASb() NO_ADSZ16(SCAS_helper(8))
#define MOVSb() NO_ADSZ16(MOVS_helper(8))
#define CMPSb() NO_ADSZ16(CMPS_helper(8))
#define STOS() NO_ADSZ16(if (unlikely(opsz16)) { STOS_helper(16) } else { STOS_helper(32) })
#define LODS() NO_ADSZ16(if (unlikely(opsz16)) { LODS_helper(16) } else { LODS_helper(32) })
#define SCAS() NO_ADSZ16(if (unlikely(opsz16)) { SCAS_helper(16) } else { SCAS_helper(32) })
#define MOVS() NO_ADSZ16(if (unlikely(opsz16)) { MOVS_helper(16) } else { MOVS_helper(32) })
#define CMPS() NO_ADSZ16(if (unlikely(opsz16)) { CMPS_helper(16) } else { CMPS_helper(32) })

#undef INSb
#undef INS
#undef OUTSb
#undef OUTS
#define INSb() NO_ADSZ16(INS_helper(8))
#define INS() NO_ADSZ16(if (unlikely(opsz16)) { INS_helper(16) } else { INS_helper(32) })
#define OUTSb() NO_ADSZ16(OUTS_helper(8))
#define OUTS() NO_ADSZ16(if (unlikely(opsz16)) { OUTS_helper(16) } else { OUTS_helper(32) })

#undef ALOb
#undef AXOv
#undef ObAL
#undef OvAX
#define ALOb(rwm, INST) NO_ADSZ16(ALOb_(rwm, INST))
#define AXOv(rwm, INST) NO_ADSZ16(AXOv_(rwm, INST))
#define ObAL(rwm, INST) NO_ADSZ16(ObAL_(rwm, INST))
#define OvAX(rwm, INST) NO_ADSZ16(OvAX_(rwm, INST))

#define adsz32 true
#define rex 0
#define modsib(a, b, c, d, e, f)  modsib_comp32(a, b, c, d, e, f, adsz16)
#define modsib_off(a, b, c, d, e, f, g) modsib_comp32(a, b, c, d, e, f, adsz16)
#define __GE_helper8(a, b, c, d, e, f) __GE_helper8_comp32(a, b, c, d, e, f, adsz16)
#define __GE_helper16(a, b, c, d, e, f) __GE_helper16_comp32(a, b, c, d, e, f, adsz16)
#define __GE_helper32(a, b, c, d, e, f) __GE_helper32_comp32(a, b, c, d, e, f, adsz16)
#define __GE_helper64(a, b, c, d, e, f) __GE_helper64_comp32(a, b, c, d, e, f, adsz16)
static bool IRAM_ATTR_CPU_EXEC1 comp32_exec1(CPUAMD64 *cpu, int stepcount)
{
#ifndef AMD64_OPT2
#define eswitch(b) switch(b)
#define ecase(a)   case a
#define ebreak     break
#define edefault   default
#define default_ud cpu_debug(cpu); THROW0(EX_UD)
#undef CX
#define CX(_1) case _1:
#else
#define eswitch(b)
#define ecase(a)   f ## a
#define ebreak     continue
#undef edefault
#define edefault \
	f0x06: f0x07: f0x0e: f0x16: f0x17: f0x1e: f0x1f: \
	f0x27: f0x2f: f0x37: f0x3f: f0x62: \
	f0x82: f0x9a: f0xc4: f0xc5: f0xc8: f0xce: f0xd4: \
	f0xd5: f0xd6: \
	f0xea: f0xf1
#define default_ud THROW0(EX_UD)
#undef CX
#define CX(_1) f ## _1:
#endif

	u8 b1;
	u8 modrm;
	OptAddr meml;
	uword addr;
	for (; stepcount > 0; stepcount--) {
	cpu->ip = cpu->next_ip;
	cpu->ip &= 0xffffffff;
	TRY(fetch8pf(cpu, &b1));
	cpu->cycle++;

#ifndef AMD64_OPT1
	if (verbose) {
		cpu_debug(cpu);
	}
#endif
	// prefix
	bool opsz16 = false;
	bool adsz16 = false;
	int rep = 0;
	/*bool lock = false;*/
	int curr_seg = -1;
#ifndef AMD64_OPT2
	for (;;) {
#define HANDLE_PREFIX(C, STMT) \
		if (b1 == C) { \
			STMT; \
			TRY(fetch8(cpu, &b1)); \
			continue; \
		}
		HANDLE_PREFIX(0x26, )
		HANDLE_PREFIX(0x2e, )
		HANDLE_PREFIX(0x36, )
		HANDLE_PREFIX(0x3e, )
		HANDLE_PREFIX(0x64, curr_seg = SEG_FS)
		HANDLE_PREFIX(0x65, curr_seg = SEG_GS)
		HANDLE_PREFIX(0x66, opsz16 = true)
		HANDLE_PREFIX(0x67, adsz16 = true)
		HANDLE_PREFIX(0xf3, rep = 1) // REP
		HANDLE_PREFIX(0xf2, rep = 2) // REPNE
		HANDLE_PREFIX(0xf0, /*lock = true*/)
#undef HANDLE_PREFIX
		break;
	}
#else
	static const DRAM_ATTR void *pfxlabel[] = {
/* 0x00 */	&&f0x00, &&f0x01, &&f0x02, &&f0x03, &&f0x04, &&f0x05, &&f0x06, &&f0x07,
/* 0x08 */	&&f0x08, &&f0x09, &&f0x0a, &&f0x0b, &&f0x0c, &&f0x0d, &&f0x0e, &&f0x0f,
/* 0x10 */	&&f0x10, &&f0x11, &&f0x12, &&f0x13, &&f0x14, &&f0x15, &&f0x16, &&f0x17,
/* 0x18 */	&&f0x18, &&f0x19, &&f0x1a, &&f0x1b, &&f0x1c, &&f0x1d, &&f0x1e, &&f0x1f,
/* 0x20 */	&&f0x20, &&f0x21, &&f0x22, &&f0x23, &&f0x24, &&f0x25, &&pfx26, &&f0x27,
/* 0x28 */	&&f0x28, &&f0x29, &&f0x2a, &&f0x2b, &&f0x2c, &&f0x2d, &&pfx2e, &&f0x2f,
/* 0x30 */	&&f0x30, &&f0x31, &&f0x32, &&f0x33, &&f0x34, &&f0x35, &&pfx36, &&f0x37,
/* 0x38 */	&&f0x38, &&f0x39, &&f0x3a, &&f0x3b, &&f0x3c, &&f0x3d, &&pfx3e, &&f0x3f,
/* 0x40 */	&&f0x40, &&f0x41, &&f0x42, &&f0x43, &&f0x44, &&f0x45, &&f0x46, &&f0x47,
/* 0x48 */	&&f0x48, &&f0x49, &&f0x4a, &&f0x4b, &&f0x4c, &&f0x4d, &&f0x4e, &&f0x4f,
/* 0x50 */	&&f0x50, &&f0x51, &&f0x52, &&f0x53, &&f0x54, &&f0x55, &&f0x56, &&f0x57,
/* 0x58 */	&&f0x58, &&f0x59, &&f0x5a, &&f0x5b, &&f0x5c, &&f0x5d, &&f0x5e, &&f0x5f,
/* 0x60 */	&&f0x60, &&f0x61, &&f0x62, &&f0x63, &&pfx64, &&pfx65, &&pfx66, &&pfx67,
/* 0x68 */	&&f0x68, &&f0x69, &&f0x6a, &&f0x6b, &&f0x6c, &&f0x6d, &&f0x6e, &&f0x6f,
/* 0x70 */	&&f0x70, &&f0x71, &&f0x72, &&f0x73, &&f0x74, &&f0x75, &&f0x76, &&f0x77,
/* 0x78 */	&&f0x78, &&f0x79, &&f0x7a, &&f0x7b, &&f0x7c, &&f0x7d, &&f0x7e, &&f0x7f,
/* 0x80 */	&&f0x80, &&f0x81, &&f0x82, &&f0x83, &&f0x84, &&f0x85, &&f0x86, &&f0x87,
/* 0x88 */	&&f0x88, &&f0x89, &&f0x8a, &&f0x8b, &&f0x8c, &&f0x8d, &&f0x8e, &&f0x8f,
/* 0x90 */	&&f0x90, &&f0x91, &&f0x92, &&f0x93, &&f0x94, &&f0x95, &&f0x96, &&f0x97,
/* 0x98 */	&&f0x98, &&f0x99, &&f0x9a, &&f0x9b, &&f0x9c, &&f0x9d, &&f0x9e, &&f0x9f,
/* 0xa0 */	&&f0xa0, &&f0xa1, &&f0xa2, &&f0xa3, &&f0xa4, &&f0xa5, &&f0xa6, &&f0xa7,
/* 0xa8 */	&&f0xa8, &&f0xa9, &&f0xaa, &&f0xab, &&f0xac, &&f0xad, &&f0xae, &&f0xaf,
/* 0xb0 */	&&f0xb0, &&f0xb1, &&f0xb2, &&f0xb3, &&f0xb4, &&f0xb5, &&f0xb6, &&f0xb7,
/* 0xb8 */	&&f0xb8, &&f0xb9, &&f0xba, &&f0xbb, &&f0xbc, &&f0xbd, &&f0xbe, &&f0xbf,
/* 0xc0 */	&&f0xc0, &&f0xc1, &&f0xc2, &&f0xc3, &&f0xc4, &&f0xc5, &&f0xc6, &&f0xc7,
/* 0xc8 */	&&f0xc8, &&f0xc9, &&f0xca, &&f0xcb, &&f0xcc, &&f0xcd, &&f0xce, &&f0xcf,
/* 0xd0 */	&&f0xd0, &&f0xd1, &&f0xd2, &&f0xd3, &&f0xd4, &&f0xd5, &&f0xd6, &&f0xd7,
/* 0xd8 */	&&f0xd8, &&f0xd9, &&f0xda, &&f0xdb, &&f0xdc, &&f0xdd, &&f0xde, &&f0xdf,
/* 0xe0 */	&&f0xe0, &&f0xe1, &&f0xe2, &&f0xe3, &&f0xe4, &&f0xe5, &&f0xe6, &&f0xe7,
/* 0xe8 */	&&f0xe8, &&f0xe9, &&f0xea, &&f0xeb, &&f0xec, &&f0xed, &&f0xee, &&f0xef,
/* 0xf0 */	&&pfxf0, &&f0xf1, &&pfxf2, &&pfxf3, &&f0xf4, &&f0xf5, &&f0xf6, &&f0xf7,
/* 0xf8 */	&&f0xf8, &&f0xf9, &&f0xfa, &&f0xfb, &&f0xfc, &&f0xfd, &&f0xfe, &&f0xff,
	};
	goto *pfxlabel[b1];
#define HANDLE_PREFIX(C, STMT) \
		pfx ## C: { \
			STMT; \
			TRY(fetch8(cpu, &b1)); \
			goto *pfxlabel[b1]; \
		}
		HANDLE_PREFIX(26, )
		HANDLE_PREFIX(2e, )
		HANDLE_PREFIX(36, )
		HANDLE_PREFIX(3e, )
		HANDLE_PREFIX(64, curr_seg = SEG_FS)
		HANDLE_PREFIX(65, curr_seg = SEG_GS)
		HANDLE_PREFIX(66, opsz16 = true)
		HANDLE_PREFIX(67, adsz16 = true)
		HANDLE_PREFIX(f3, rep = 1) // REP
		HANDLE_PREFIX(f2, rep = 2) // REPNE
		HANDLE_PREFIX(f0, /*lock = true*/)
#undef HANDLE_PREFIX
#endif
	eswitch(b1) {
#define I(_case, _rm, _rwm, _op) _case { _rm(_rwm, _op); ebreak; }
#include "amd64ins.def"
I(C(0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47), PlusRegv, 0, INC)
I(C(0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f), PlusRegv, 0, DEC)
I(C(0x60), _,      0, PUSHA)
I(C(0x61), _,      0, POPA)
#undef I

#undef CX
#define CX(_1) case _1:
#define GRPBEG TRY(peek8a(cpu, &modrm)); switch((modrm >> 3) & 7) {
#define GRPCASE(_case, _rm, _rwm, _op) _case { _rm(_rwm, _op); ebreak; }
#define GRPEND default: default_ud; } ebreak;

	ecase(0x80): /*ecase(0x82):*/ { // G1b
GRPBEG
#define IG1b GRPCASE
#include "amd64ins.def"
#undef IG1b
GRPEND
	}

	ecase(0x81): { // G1v
GRPBEG
#define IG1v GRPCASE
#include "amd64ins.def"
#undef IG1v
GRPEND
	}

	ecase(0x83): { // G1vIb
GRPBEG
#define IG1vIb GRPCASE
#include "amd64ins.def"
#undef IG1vIb
GRPEND
	}

	ecase(0xc0): { // G2b
GRPBEG
#define IG2b GRPCASE
#include "amd64ins.def"
#undef IG2b
GRPEND
	}

	ecase(0xc1): { // G2v
GRPBEG
#define IG2v GRPCASE
#include "amd64ins.def"
#undef IG2v
GRPEND
	}

	ecase(0xd0): { // G2b1
GRPBEG
#define IG2b1 GRPCASE
#include "amd64ins.def"
#undef IG2b1
GRPEND
	}

	ecase(0xd1): { // G2v1
GRPBEG
#define IG2v1 GRPCASE
#include "amd64ins.def"
#undef IG2v1
GRPEND
	}

	ecase(0xd2): { // G2bC
GRPBEG
#define IG2bC GRPCASE
#include "amd64ins.def"
#undef IG2bC
GRPEND
	}

	ecase(0xd3): { // G2v1
GRPBEG
#define IG2vC GRPCASE
#include "amd64ins.def"
#undef IG2vC
GRPEND
	}

	ecase(0xf6): { // G3b
GRPBEG
#define IG3b GRPCASE
#include "amd64ins.def"
#undef IG3b
GRPEND
	}

	ecase(0xf7): { // G3v
GRPBEG
#define IG3v GRPCASE
#include "amd64ins.def"
#undef IG3v
GRPEND
	}

	ecase(0xfe): { // G4
GRPBEG
#define IG4 GRPCASE
#include "amd64ins.def"
#undef IG4
GRPEND
	}

	ecase(0xff): { // G5
GRPBEG
#define IG5 GRPCASE
#include "amd64ins.def"
#undef IG5
GRPEND
	}
	ecase(0x0f): { // two byte
		TRY(fetch8(cpu, &b1));
		switch(b1) {
#define I2(_case, _rm, _rwm, _op) _case { _rm(_rwm, _op); ebreak; }
#include "amd64ins.def"
I2(C(0x34), _,       0, SYSENTER)
I2(C(0x35), _,       0, SYSEXIT)
#undef I2

		case 0x00: { // G6
GRPBEG
#define IG6 GRPCASE
#include "amd64ins.def"
#undef IG6
GRPEND
		}

		case 0x01: { // G7
GRPBEG
#define IG7 GRPCASE
#include "amd64ins.def"
#undef IG7
GRPEND
		}

		case 0xba: { // G8
GRPBEG
#define IG8 GRPCASE
#include "amd64ins.def"
#undef IG8
GRPEND
		}

		case 0xc7: { // G9
GRPBEG
#define IG9 GRPCASE
#include "amd64ins.def"
#undef IG9
GRPEND
		}
		// three byte
		case 0x38: {
			TRY(fetch8(cpu, &b1));
			switch(b1) {
#define I3_38(_case, _rm, _rwm, _op) _case { _rm(_rwm, _op); ebreak; }
#include "amd64ins.def"
#undef I3_38
			default: default_ud;
			}
			ebreak;
		}
		case 0x3a: {
			TRY(fetch8(cpu, &b1));
			switch(b1) {
#define I3_3a(_case, _rm, _rwm, _op) _case { _rm(_rwm, _op); ebreak; }
#include "amd64ins.def"
#undef I3_3a
			default: default_ud;
			}
			ebreak;
		}
		default: default_ud;
		}
		ebreak;
	}

	edefault: default_ud;
	}
	}
	return true;
}
#undef rex
#undef adsz32
#undef modsib
#undef modsib_off
#undef __GE_helper8
#undef __GE_helper16
#undef __GE_helper32
#undef __GE_helper64
