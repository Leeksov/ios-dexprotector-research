"""
DexProtector-style ARM64 control-flow-flattening discovery for IDA 9.x.

This module intentionally does not modify the database or the input binary.
It recovers:

* the stack/frame slot used as the CFF state;
* the dispatcher entry;
* the set of constants written to the state slot;
* a state-value -> real case-entry mapping.

The microcode optimizer imports this module and performs the CFG rewrite.
Keeping discovery separate makes it possible to audit a function without
touching Hex-Rays microcode.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import ida_funcs
import ida_gdl
import ida_idaapi
import ida_idp
import ida_hexrays
import ida_nalt
import idc


MAX_SIMULATED_BLOCKS = 320
MIN_STATES = 3
MIN_DISPATCHER_INDEGREE = 4
STACK_MCODE_BASE = -1

_REGISTER_RE = re.compile(r"\b([WX][0-9]+|WZR|XZR|SP|WSP)\b", re.I)
_MEMORY_RE = re.compile(r"\[([^\]]+)\]")


def u32(value):
    return value & 0xFFFFFFFF


def s32(value):
    value &= 0xFFFFFFFF
    return value - 0x100000000 if value & 0x80000000 else value


def mnemonic(ea):
    return (idc.print_insn_mnem(ea) or "").upper()


def operands(ea):
    result = []
    for index in range(8):
        text = idc.print_operand(ea, index)
        if not text:
            break
        result.append(text)
    return result


def register_name(text):
    match = _REGISTER_RE.search(text or "")
    return match.group(1).upper() if match else None


def canonical_wreg(reg):
    if not reg:
        return None
    reg = reg.upper()
    if reg == "XZR":
        return "WZR"
    if reg == "SP":
        return "WSP"
    if reg.startswith("X") and reg[1:].isdigit():
        return "W" + reg[1:]
    return reg


def is_store_mnemonic(mnem):
    return mnem.startswith("STR") or mnem.startswith("STUR")


def is_load_mnemonic(mnem):
    return mnem.startswith("LDR") or mnem.startswith("LDUR")


def immediate(ea, operand_index):
    text = idc.print_operand(ea, operand_index)
    if not text:
        return None
    if "#" not in text and not re.fullmatch(
        r"-?(?:0x[0-9a-f]+|\d+)", text, re.I
    ):
        return None
    try:
        return u32(idc.get_operand_value(ea, operand_index))
    except Exception:
        return None


def signed64(value):
    value = int(value) & 0xFFFFFFFFFFFFFFFF
    if value & 0x8000000000000000:
        value -= 0x10000000000000000
    return value


def format_memory_key(base, offset):
    offset = int(offset)
    if offset == 0:
        return base
    if offset < 0:
        return "%s,#-0X%X" % (base, -offset)
    return "%s,#0X%X" % (base, offset)


def memory_key(text, ea=None, operand_index=None, aliases=None):
    match = _MEMORY_RE.search(text or "")
    if not match:
        return None
    raw = re.sub(r"\s+", "", match.group(1).upper())
    if (
        ea is not None
        and operand_index is not None
        and ("VAR_" in raw or "+" in raw)
    ):
        base_match = re.match(r"(X[0-9]+|SP)", raw)
        if base_match:
            displacement = signed64(
                idc.get_operand_value(ea, operand_index)
            )
            base = base_match.group(1)
            raw = format_memory_key(base, displacement)
    parsed = parse_memory_key(raw)
    if parsed is None:
        return raw
    base, offset = parsed
    if aliases and base in aliases:
        base, base_offset = aliases[base]
        offset += base_offset
    return format_memory_key(base, offset)


def update_address_aliases(ea, mnem, ops, aliases):
    """Track simple X-register frame/stack address calculations."""
    if not ops:
        return
    dst = register_name(ops[0])
    if not dst or not dst.startswith("X"):
        return
    if mnem == "MOV" and len(ops) >= 2:
        src = register_name(ops[1])
        if src in aliases:
            aliases[dst] = aliases[src]
            return
        if src in ("SP", "X29"):
            aliases[dst] = (src, 0)
            return
    if mnem in ("ADD", "SUB") and len(ops) >= 3:
        src = register_name(ops[1])
        if src in aliases:
            base, base_offset = aliases[src]
        elif src in ("SP", "X29"):
            base, base_offset = src, 0
        else:
            aliases.pop(dst, None)
            return
        try:
            delta = signed64(idc.get_operand_value(ea, 2))
        except Exception:
            aliases.pop(dst, None)
            return
        if mnem == "SUB":
            delta = -delta
        aliases[dst] = (base, base_offset + delta)
        return
    aliases.pop(dst, None)


def parse_memory_key(key):
    """Return (processor-register name, signed offset) for [base,#offset]."""
    if not key:
        return None
    parts = key.replace(" ", "").split(",")
    if not parts:
        return None
    base = parts[0].upper()
    if not re.fullmatch(r"(?:X[0-9]+|SP)", base):
        return None
    offset = 0
    if len(parts) > 1:
        raw = parts[1].replace("#", "")
        try:
            offset = int(raw, 0)
        except ValueError:
            return None
    if len(parts) > 2:
        return None
    return base, offset


def normalize_memory_key(key):
    """Return one stable spelling for an assembly memory-slot key."""
    parsed = parse_memory_key(key)
    if parsed is None:
        return key
    return format_memory_key(*parsed)


def memory_keys_equal(left, right):
    """Compare memory keys independent of legacy ``#4``/``#0X4`` spelling."""
    left_parsed = parse_memory_key(left)
    right_parsed = parse_memory_key(right)
    if left_parsed is not None and right_parsed is not None:
        return left_parsed == right_parsed
    return left == right


def state_slot_microcode_key(state_key):
    """
    Convert an assembly memory key into (micro-register, signed offset).

    AArch64 Wn/Xn aliases intentionally map to the same micro-register.
    """
    parsed = parse_memory_key(state_key)
    if parsed is None:
        return None
    base, offset = parsed
    if base == "SP":
        # Hex-Rays promotes direct SP-relative locals to mop_S operands.
        return STACK_MCODE_BASE, int(offset)
    preg = ida_idp.str2reg(base)
    if preg < 0:
        return None
    mreg = ida_hexrays.reg2mreg(preg)
    if mreg < 0:
        return None
    return int(mreg), int(offset)


def iter_block_heads(block):
    ea = block.start_ea
    while ea < block.end_ea:
        yield ea
        ea = idc.next_head(ea, block.end_ea)


def collect_blocks(func):
    blocks = list(ida_gdl.FlowChart(func, flags=ida_gdl.FC_PREDS))
    return blocks, {block.start_ea: block for block in blocks}


def collect_constant_writes(blocks):
    """
    Track local constant expressions ending in a store to a memory slot.
    """
    writes = defaultdict(list)
    for block in blocks:
        known = {}
        aliases = {}
        for ea in iter_block_heads(block):
            mnem = mnemonic(ea)
            ops = operands(ea)
            if not ops:
                continue
            update_address_aliases(ea, mnem, ops, aliases)

            dst = canonical_wreg(register_name(ops[0]))
            if mnem in ("MOV", "MOVZ") and len(ops) >= 2 and dst:
                value = immediate(ea, 1)
                if value is not None:
                    known[dst] = value
                    continue
            if mnem == "MOVN" and len(ops) >= 2 and dst:
                value = immediate(ea, 1)
                shift = immediate(ea, 2) if len(ops) >= 3 else 0
                if value is not None:
                    known[dst] = u32(~((value & 0xFFFF) << (shift or 0)))
                    continue
            if mnem == "MOVK" and len(ops) >= 2 and dst:
                value = immediate(ea, 1)
                shift = immediate(ea, 2) if len(ops) >= 3 else 0
                if value is not None and dst in known:
                    shift = shift or 0
                    mask = u32(0xFFFF << shift)
                    known[dst] = u32(
                        (known[dst] & ~mask) | ((value & 0xFFFF) << shift)
                    )
                    continue
            if mnem in ("ADD", "SUB", "EOR", "AND", "ORR") and len(ops) >= 3 and dst:
                lhs = canonical_wreg(register_name(ops[1]))
                rhs = immediate(ea, 2)
                if lhs in known and rhs is not None:
                    if mnem == "ADD":
                        known[dst] = u32(known[lhs] + rhs)
                    elif mnem == "SUB":
                        known[dst] = u32(known[lhs] - rhs)
                    elif mnem == "EOR":
                        known[dst] = u32(known[lhs] ^ rhs)
                    elif mnem == "AND":
                        known[dst] = u32(known[lhs] & rhs)
                    else:
                        known[dst] = u32(known[lhs] | rhs)
                    continue

            if is_store_mnemonic(mnem) and len(ops) >= 2:
                src = canonical_wreg(register_name(ops[0]))
                key = memory_key(ops[1], ea, 1, aliases)
                if key and src in known:
                    writes[key].append((ea, known[src], block.start_ea))

            if dst and mnem not in (
                "CMP",
                "CMN",
                "TST",
                "STR",
                "STRB",
                "STRH",
                "STUR",
                "STURB",
                "STURH",
                "STP",
            ):
                known.pop(dst, None)

    return writes


def detect_state_slot(blocks):
    """
    Rank constant-written slots by distinct 32-bit values.

    This remains the fallback for non-standard dispatchers. The primary CFF
    path is dispatcher-first and can identify a state slot even when most or
    all transition values are computed in microcode.
    """
    writes = collect_constant_writes(blocks)
    if not writes:
        raise RuntimeError("no constant stores found")

    def score(item):
        _key, entries = item
        distinct = len({value for _ea, value, _block in entries})
        return distinct * 1000 + len(entries)

    state_key, entries = max(writes.items(), key=score)
    return state_key, entries, writes


def _dispatcher_block_loads(block):
    aliases = {}
    loads = []
    mnems = []
    for ea in iter_block_heads(block):
        mnem = mnemonic(ea)
        ops = operands(ea)
        mnems.append(mnem)
        update_address_aliases(ea, mnem, ops, aliases)
        if not is_load_mnemonic(mnem) or len(ops) < 2:
            continue
        dst = canonical_wreg(register_name(ops[0]))
        if not dst or not dst.startswith("W"):
            continue
        key = memory_key(ops[1], ea, 1, aliases)
        if state_slot_microcode_key(key) is not None:
            loads.append((key, dst))
    conditional = any(
        mnem.startswith("B.")
        or mnem in ("CBZ", "CBNZ", "TBZ", "TBNZ")
        for mnem in mnems
    )
    fingerprint = (
        bool(loads)
        and "EOR" in mnems
        and ("ADD" in mnems or "SUB" in mnems)
        and "CMP" in mnems
        and conditional
    )
    return loads, fingerprint


def detect_cff_layout(blocks):
    """
    Select the dispatcher and state slot together.

    DexProtector's dispatcher fingerprint is stronger than the number of
    assembly-visible state constants. This recovers sparse functions whose
    transitions use CSEL, shared joins, STUR/LDUR, or computed frame aliases.
    """
    all_writes = collect_constant_writes(blocks)
    candidates = []
    for block in blocks:
        indegree = len(list(block.preds()))
        if indegree < MIN_DISPATCHER_INDEGREE:
            continue
        loads, fingerprint = _dispatcher_block_loads(block)
        for key, _dst in loads:
            entries = all_writes.get(key, [])
            distinct = len({value for _ea, value, _block in entries})
            score = (
                (1000000 if fingerprint else 0)
                + indegree * 10000
                + distinct * 100
                + len(entries)
            )
            candidates.append(
                (
                    score,
                    key,
                    entries,
                    block,
                    indegree,
                    fingerprint,
                )
            )
    if candidates:
        candidates.sort(reverse=True, key=lambda item: item[0])
        best = candidates[0]
        if best[5] or len(
            {value for _ea, value, _block in best[2]}
        ) >= MIN_STATES:
            return (
                best[1],
                best[2],
                all_writes,
                best[3],
                best[4],
                best[5],
            )

    state_key, entries, all_writes = detect_state_slot(blocks)
    best, _ranked = detect_dispatcher(blocks, state_key)
    _score, _ea, dispatcher, loads_state, indegree = best
    return (
        state_key,
        entries,
        all_writes,
        dispatcher,
        indegree,
        False,
    )


def detect_dispatcher(blocks, state_key):
    candidates = []
    for block in blocks:
        loads_state = False
        aliases = {}
        for ea in iter_block_heads(block):
            mnem = mnemonic(ea)
            ops = operands(ea)
            update_address_aliases(ea, mnem, ops, aliases)
            if is_load_mnemonic(mnem) and len(ops) >= 2:
                if memory_keys_equal(
                    memory_key(ops[1], ea, 1, aliases),
                    state_key,
                ):
                    loads_state = True
                    break
        indegree = len(list(block.preds()))
        score = indegree * 100 + (10000 if loads_state else 0)
        candidates.append((score, block.start_ea, block, loads_state, indegree))
    candidates.sort(reverse=True, key=lambda item: item[0])
    if not candidates:
        raise RuntimeError("function has no basic blocks")
    return candidates[0], candidates[:10]


def condition_holds(cond, flags):
    n, z, c, v = flags
    return {
        "EQ": z,
        "NE": not z,
        "CS": c,
        "HS": c,
        "CC": not c,
        "LO": not c,
        "MI": n,
        "PL": not n,
        "VS": v,
        "VC": not v,
        "HI": c and not z,
        "LS": (not c) or z,
        "GE": n == v,
        "LT": n != v,
        "GT": (not z) and (n == v),
        "LE": z or (n != v),
        "AL": True,
    }.get(cond)


def sub_flags(lhs, rhs):
    lhs = u32(lhs)
    rhs = u32(rhs)
    result = u32(lhs - rhs)
    n = bool(result & 0x80000000)
    z = result == 0
    c = lhs >= rhs
    v = bool(((lhs ^ rhs) & (lhs ^ result) & 0x80000000))
    return n, z, c, v


def eval_operand(ea, index, regs):
    text = idc.print_operand(ea, index)
    reg = canonical_wreg(register_name(text))
    if reg in ("WZR", "WSP"):
        return 0 if reg == "WZR" else regs.get(reg)
    if reg in regs:
        return regs[reg]
    return immediate(ea, index)


def block_has_state_write(block, state_key):
    aliases = {}
    for ea in iter_block_heads(block):
        mnem = mnemonic(ea)
        ops = operands(ea)
        update_address_aliases(ea, mnem, ops, aliases)
        if is_store_mnemonic(mnem) and len(ops) >= 2:
            if memory_keys_equal(
                memory_key(ops[1], ea, 1, aliases),
                state_key,
            ):
                return True
    return False


def block_has_semantic_store(block):
    """A dispatcher decision tree is read/compare-only; stores start a case."""
    return any(
        is_store_mnemonic(mnemonic(ea))
        for ea in iter_block_heads(block)
    )


def block_has_meaningful_call(block):
    return any(mnemonic(ea) in ("BL", "BLR", "SVC") for ea in iter_block_heads(block))


def block_is_exit(block):
    heads = list(iter_block_heads(block))
    return bool(heads) and mnemonic(heads[-1]) in (
        "RET",
        "ERET",
        "BR",
        "UDF",
        "BRK",
        "HLT",
    )


def state_load_register(dispatcher, state_key):
    """Return the canonical register receiving the dispatcher state."""
    aliases = {}
    for ea in iter_block_heads(dispatcher):
        mnem = mnemonic(ea)
        ops = operands(ea)
        update_address_aliases(ea, mnem, ops, aliases)
        if (
            is_load_mnemonic(mnem)
            and len(ops) >= 2
            and memory_keys_equal(
                memory_key(ops[1], ea, 1, aliases),
                state_key,
            )
        ):
            return canonical_wreg(
                register_name(ops[0])
            )
    return None


def branch_condition_registers(block):
    """Return registers consumed by the block's terminal condition."""
    heads = list(iter_block_heads(block))
    for ea in reversed(heads):
        mnem = mnemonic(ea)
        ops = operands(ea)
        if mnem in ("CBZ", "CBNZ", "TBZ", "TBNZ"):
            reg = canonical_wreg(
                register_name(ops[0] if ops else "")
            )
            return {reg} if reg else set()
        if mnem in ("CMP", "CMN", "TST", "CCMP", "CCMN"):
            return {
                reg
                for reg in (
                    canonical_wreg(register_name(op))
                    for op in ops[:2]
                )
                if reg
            }
    return set()


def execute_block(block, state_key, regs, flags):
    branch = None
    aliases = {}
    for ea in iter_block_heads(block):
        mnem = mnemonic(ea)
        ops = operands(ea)
        if not ops:
            continue
        update_address_aliases(ea, mnem, ops, aliases)
        dst = canonical_wreg(register_name(ops[0]))

        if is_load_mnemonic(mnem) and len(ops) >= 2 and dst:
            if memory_keys_equal(
                memory_key(ops[1], ea, 1, aliases),
                state_key,
            ):
                regs[dst] = regs["__STATE__"]
            else:
                regs.pop(dst, None)
        elif mnem in ("MOV", "MOVZ") and len(ops) >= 2 and dst:
            value = eval_operand(ea, 1, regs)
            if value is None:
                regs.pop(dst, None)
            else:
                regs[dst] = value
        elif mnem == "MOVN" and len(ops) >= 2 and dst:
            value = immediate(ea, 1)
            shift = immediate(ea, 2) if len(ops) >= 3 else 0
            if value is None:
                regs.pop(dst, None)
            else:
                regs[dst] = u32(
                    ~((value & 0xFFFF) << (shift or 0))
                )
        elif mnem == "MOVK" and len(ops) >= 2 and dst:
            value = immediate(ea, 1)
            shift = immediate(ea, 2) if len(ops) >= 3 else 0
            if value is not None and dst in regs:
                shift = shift or 0
                mask = u32(0xFFFF << shift)
                regs[dst] = u32(
                    (regs[dst] & ~mask) | ((value & 0xFFFF) << shift)
                )
            else:
                regs.pop(dst, None)
        elif mnem in ("EOR", "ADD", "SUB", "AND", "ORR") and len(ops) >= 3 and dst:
            lhs = eval_operand(ea, 1, regs)
            rhs = eval_operand(ea, 2, regs)
            if lhs is None or rhs is None:
                regs.pop(dst, None)
            elif mnem == "EOR":
                regs[dst] = u32(lhs ^ rhs)
            elif mnem == "ADD":
                regs[dst] = u32(lhs + rhs)
            elif mnem == "SUB":
                regs[dst] = u32(lhs - rhs)
            elif mnem == "AND":
                regs[dst] = u32(lhs & rhs)
            else:
                regs[dst] = u32(lhs | rhs)
        elif mnem in ("CMP", "CMN") and len(ops) >= 2:
            lhs = eval_operand(ea, 0, regs)
            rhs = eval_operand(ea, 1, regs)
            if lhs is not None and rhs is not None:
                flags = sub_flags(lhs, rhs if mnem == "CMP" else u32(-rhs))
            else:
                flags = None
        elif mnem == "TST" and len(ops) >= 2:
            lhs = eval_operand(ea, 0, regs)
            rhs = eval_operand(ea, 1, regs)
            if lhs is None or rhs is None:
                flags = None
            else:
                result = u32(lhs & rhs)
                flags = (
                    bool(result & 0x80000000),
                    result == 0,
                    False,
                    False,
                )
        elif mnem in ("CCMP", "CCMN") and len(ops) >= 4:
            decision = (
                condition_holds(ops[3].upper(), flags)
                if flags is not None
                else None
            )
            if decision is False:
                nzcv = immediate(ea, 2)
                flags = (
                    bool(nzcv & 8),
                    bool(nzcv & 4),
                    bool(nzcv & 2),
                    bool(nzcv & 1),
                ) if nzcv is not None else None
            elif decision is True:
                lhs = eval_operand(ea, 0, regs)
                rhs = eval_operand(ea, 1, regs)
                if lhs is None or rhs is None:
                    flags = None
                elif mnem == "CCMP":
                    flags = sub_flags(lhs, rhs)
                else:
                    flags = sub_flags(lhs, u32(-rhs))
            else:
                flags = None
        elif mnem in ("CSEL", "CSINC", "CSINV", "CSNEG") and len(ops) >= 4 and dst:
            decision = (
                condition_holds(ops[3].upper(), flags)
                if flags is not None
                else None
            )
            lhs = eval_operand(ea, 1, regs)
            rhs = eval_operand(ea, 2, regs)
            if decision is None or lhs is None or rhs is None:
                regs.pop(dst, None)
            elif decision:
                regs[dst] = u32(lhs)
            elif mnem == "CSEL":
                regs[dst] = u32(rhs)
            elif mnem == "CSINC":
                regs[dst] = u32(rhs + 1)
            elif mnem == "CSINV":
                regs[dst] = u32(~rhs)
            else:
                regs[dst] = u32(-rhs)
        elif mnem.startswith("B."):
            cond = mnem.split(".", 1)[1]
            decision = condition_holds(cond, flags) if flags is not None else None
            branch = ("conditional", ea, idc.get_operand_value(ea, 0), decision)
        elif mnem in ("CBZ", "CBNZ") and len(ops) >= 2:
            value = eval_operand(ea, 0, regs)
            decision = None
            if value is not None:
                decision = value == 0
                if mnem == "CBNZ":
                    decision = not decision
            branch = (
                "conditional",
                ea,
                idc.get_operand_value(ea, 1),
                decision,
            )
        elif mnem in ("TBZ", "TBNZ") and len(ops) >= 3:
            value = eval_operand(ea, 0, regs)
            bit = immediate(ea, 1)
            decision = None
            if value is not None and bit is not None and bit < 32:
                decision = ((value >> bit) & 1) == 0
                if mnem == "TBNZ":
                    decision = not decision
            branch = (
                "conditional",
                ea,
                idc.get_operand_value(ea, 2),
                decision,
            )
        elif mnem == "B":
            branch = ("direct", ea, idc.get_operand_value(ea, 0), True)
        elif dst and mnem not in ("STR", "STRB", "STRH", "STP"):
            regs.pop(dst, None)
    return regs, flags, branch


def collect_entry_constants(func, dispatcher):
    regs = {}
    ea = func.start_ea
    while ea < dispatcher.start_ea:
        mnem = mnemonic(ea)
        ops = operands(ea)
        if ops:
            dst = canonical_wreg(register_name(ops[0]))
            if mnem in ("MOV", "MOVZ") and len(ops) >= 2 and dst:
                value = eval_operand(ea, 1, regs)
                if value is not None:
                    regs[dst] = value
            elif mnem == "MOVK" and len(ops) >= 2 and dst:
                value = immediate(ea, 1)
                shift = immediate(ea, 2) if len(ops) >= 3 else 0
                if value is not None and dst in regs:
                    shift = shift or 0
                    mask = u32(0xFFFF << shift)
                    regs[dst] = u32(
                        (regs[dst] & ~mask) | ((value & 0xFFFF) << shift)
                    )
            elif mnem in ("EOR", "ADD", "SUB", "AND", "ORR") and len(ops) >= 3 and dst:
                lhs = eval_operand(ea, 1, regs)
                rhs = eval_operand(ea, 2, regs)
                if lhs is not None and rhs is not None:
                    if mnem == "EOR":
                        regs[dst] = u32(lhs ^ rhs)
                    elif mnem == "ADD":
                        regs[dst] = u32(lhs + rhs)
                    elif mnem == "SUB":
                        regs[dst] = u32(lhs - rhs)
                    elif mnem == "AND":
                        regs[dst] = u32(lhs & rhs)
                    else:
                        regs[dst] = u32(lhs | rhs)
            elif dst and mnem not in (
                "CMP",
                "CMN",
                "TST",
                "STR",
                "STRB",
                "STRH",
                "STP",
            ):
                regs.pop(dst, None)
        ea = idc.next_head(ea, dispatcher.start_ea)
    return regs


def canonical_memory_key(key, aliases):
    """Resolve a memory key through the currently known frame aliases."""
    parsed = parse_memory_key(key)
    if parsed is None:
        return key
    base, offset = parsed
    if base in aliases:
        base, base_offset = aliases[base]
        offset += base_offset
    return format_memory_key(base, offset)


def collect_pre_dispatch_state_writes(func, dispatcher_ea, state_key):
    """
    Recover constant state stores in the straight-line function prologue.

    IDA can split an address calculation and its store into adjacent basic
    blocks. ``collect_constant_writes()`` resets aliases at every block, so it
    misses those stores. This scanner keeps the prologue's register aliases
    and also equates slots addressed through ``sp``, ``x29`` and ``x19``.
    """
    known = {}
    aliases = {}
    writes = []
    ea = func.start_ea
    while ea < dispatcher_ea:
        mnem = mnemonic(ea)
        ops = operands(ea)
        if not ops:
            ea = idc.next_head(ea, dispatcher_ea)
            continue

        update_address_aliases(ea, mnem, ops, aliases)
        dst = canonical_wreg(register_name(ops[0]))

        if mnem in ("MOV", "MOVZ") and len(ops) >= 2 and dst:
            value = immediate(ea, 1)
            if value is not None:
                known[dst] = value
            else:
                known.pop(dst, None)
        elif mnem == "MOVN" and len(ops) >= 2 and dst:
            value = immediate(ea, 1)
            shift = immediate(ea, 2) if len(ops) >= 3 else 0
            if value is not None:
                known[dst] = u32(
                    ~((value & 0xFFFF) << (shift or 0))
                )
            else:
                known.pop(dst, None)
        elif mnem == "MOVK" and len(ops) >= 2 and dst:
            value = immediate(ea, 1)
            shift = immediate(ea, 2) if len(ops) >= 3 else 0
            if value is not None and dst in known:
                shift = shift or 0
                mask = u32(0xFFFF << shift)
                known[dst] = u32(
                    (known[dst] & ~mask)
                    | ((value & 0xFFFF) << shift)
                )
            else:
                known.pop(dst, None)
        elif (
            mnem in ("ADD", "SUB", "EOR", "AND", "ORR")
            and len(ops) >= 3
            and dst
        ):
            lhs = eval_operand(ea, 1, known)
            rhs = eval_operand(ea, 2, known)
            if lhs is None or rhs is None:
                known.pop(dst, None)
            elif mnem == "ADD":
                known[dst] = u32(lhs + rhs)
            elif mnem == "SUB":
                known[dst] = u32(lhs - rhs)
            elif mnem == "EOR":
                known[dst] = u32(lhs ^ rhs)
            elif mnem == "AND":
                known[dst] = u32(lhs & rhs)
            else:
                known[dst] = u32(lhs | rhs)
        elif is_store_mnemonic(mnem) and len(ops) >= 2:
            src = canonical_wreg(register_name(ops[0]))
            key = memory_key(ops[1], ea, 1, aliases)
            expected = canonical_memory_key(state_key, aliases)
            if (
                key is not None
                and canonical_memory_key(key, aliases) == expected
                and src in known
            ):
                writes.append((ea, u32(known[src])))
        elif mnem == "STP" and len(ops) >= 3:
            key = memory_key(ops[2], ea, 2, aliases)
            parsed = parse_memory_key(
                canonical_memory_key(key, aliases)
            )
            expected = parse_memory_key(
                canonical_memory_key(state_key, aliases)
            )
            first_text = ops[0].strip().upper()
            stride = 4 if first_text.startswith("W") else 8
            if parsed is not None and expected is not None:
                base, offset = parsed
                expected_base, expected_offset = expected
                if base == expected_base:
                    for index, source_text in enumerate(ops[:2]):
                        src = canonical_wreg(
                            register_name(source_text)
                        )
                        if (
                            offset + index * stride
                            == expected_offset
                            and src in known
                        ):
                            writes.append(
                                (ea, u32(known[src]))
                            )
        elif dst and mnem not in ("CMP", "CMN", "TST", "STP"):
            known.pop(dst, None)

        ea = idc.next_head(ea, dispatcher_ea)
    return writes


def resolve_case_details(
    state, dispatcher, by_start, state_key, entry_constants=None
):
    current = dispatcher.start_ea
    state_reg = state_load_register(dispatcher, state_key)
    regs = dict(entry_constants or {})
    regs["__STATE__"] = u32(state)
    flags = None
    visited = set()

    for _ in range(MAX_SIMULATED_BLOCKS):
        if current in visited:
            # Returning the repeated block is useful to distinguish a proven
            # dispatcher trap from an unresolved state.
            return current, "loop", dict(regs)
        visited.add(current)
        block = by_start.get(current)
        if block is None:
            return current, "outside", dict(regs)

        if current != dispatcher.start_ea:
            if (
                block_has_state_write(block, state_key)
                or block_has_semantic_store(block)
                or block_has_meaningful_call(block)
            ):
                return current, "case", dict(regs)

        entry_regs = dict(regs)
        regs, flags, branch = execute_block(block, state_key, regs, flags)
        if branch:
            kind, branch_ea, target, decision = branch
            if kind == "direct":
                target_block = by_start.get(target)
                if (
                    target_block is None
                    or not list(iter_block_heads(target_block))
                ):
                    # IDA represents a tail branch to another function as an
                    # external/synthetic successor.  The real case entry is
                    # the current in-function block, not the callee address.
                    return current, "exit", entry_regs
                current = target
                continue
            if decision is None:
                condition_regs = branch_condition_registers(
                    block
                )
                if (
                    current != dispatcher.start_ea
                    and state_reg
                    and condition_regs
                    and (
                        state_reg not in condition_regs
                        or state_reg not in regs
                    )
                ):
                    # The state has already selected a real case whose own
                    # branch depends on live program data.  A case can reuse
                    # the dispatcher's state register after overwriting it
                    # with a semantic load, so an absent state register is
                    # also proof that the original state no longer controls
                    # this condition.
                    return current, "case", entry_regs
                return current, "unknown-condition", entry_regs
            current = (
                target
                if decision
                else idc.next_head(branch_ea, ida_idaapi.BADADDR)
            )
            continue

        if block_is_exit(block):
            return current, "exit", entry_regs
        successors = list(block.succs())
        if len(successors) == 1:
            current = successors[0].start_ea
            continue
        return current, "ambiguous-successors", entry_regs

    return None, "limit", dict(regs)


def resolve_case(
    state, dispatcher, by_start, state_key, entry_constants=None
):
    target, reason, _regs = resolve_case_details(
        state,
        dispatcher,
        by_start,
        state_key,
        entry_constants,
    )
    return target, reason


def dispatcher_liveout(regs, entry_constants):
    """Keep only dispatcher-produced 32-bit constants needed by a case."""
    baseline = entry_constants or {}
    return {
        reg: u32(value)
        for reg, value in regs.items()
        if reg != "__STATE__"
        and reg not in ("WZR", "WSP")
        and baseline.get(reg) != value
    }


@dataclass
class CFFAnalysis:
    function_ea: int
    function_end: int
    block_count: int
    state_key: str
    state_mcode_key: tuple
    dispatcher_ea: int
    dispatcher_indegree: int
    states: tuple
    state_to_ea: dict
    state_loop_ea: dict
    state_exit_ea: dict
    state_reasons: dict
    state_entry_regs: dict
    entry_constants: dict
    initial_state: int | None
    confidence: float
    candidate_slots: dict

    @property
    def resolved_count(self):
        return len(self.state_to_ea)


def report_path_for_function(function_ea):
    input_path = Path(ida_nalt.get_input_file_path())
    return input_path.with_name(
        "%s.cff_%X.json" % (input_path.name, function_ea)
    )


def load_analysis_report(function_ea):
    """
    Load a report produced by ida_cff_deobfuscator.py.

    Report loading is deliberately cheap and safe inside a Hex-Rays callback.
    Full assembly discovery should be performed before decompilation and then
    cached; calling thousands of disassembly APIs from hxe_mba_maturity makes
    large functions unnecessarily fragile.
    """
    func = ida_funcs.get_func(function_ea)
    if not func:
        return None
    path = report_path_for_function(func.start_ea)
    if not path.exists():
        return None
    payload = json.loads(path.read_text(encoding="utf-8"))
    state_key = normalize_memory_key(payload["state_slot"])
    state_mcode_key = state_slot_microcode_key(state_key)
    if state_mcode_key is None:
        return None
    states = tuple(int(item["value"]) & 0xFFFFFFFF for item in payload["states"])
    state_to_ea = {
        int(item["value"]) & 0xFFFFFFFF: int(item["target"])
        for item in payload["states"]
        if item.get("target") is not None and item.get("reason") == "case"
    }
    state_loop_ea = {
        int(item["value"]) & 0xFFFFFFFF: int(item["target"])
        for item in payload["states"]
        if item.get("target") is not None and item.get("reason") == "loop"
    }
    state_exit_ea = {
        int(item["value"]) & 0xFFFFFFFF: int(item["target"])
        for item in payload["states"]
        if item.get("target") is not None and item.get("reason") == "exit"
    }
    state_reasons = {
        int(item["value"]) & 0xFFFFFFFF: item.get("reason", "")
        for item in payload["states"]
    }
    return CFFAnalysis(
        function_ea=int(payload["function"]),
        function_end=int(payload.get("function_end", func.end_ea)),
        block_count=len(list(ida_gdl.FlowChart(func))),
        state_key=state_key,
        state_mcode_key=state_mcode_key,
        dispatcher_ea=int(payload["dispatcher"]),
        dispatcher_indegree=int(payload["dispatcher_indegree"]),
        states=states,
        state_to_ea=state_to_ea,
        state_loop_ea=state_loop_ea,
        state_exit_ea=state_exit_ea,
        state_reasons=state_reasons,
        state_entry_regs={},
        entry_constants=payload.get("entry_constants", {}),
        initial_state=payload.get("initial_state"),
        confidence=min(
            1.0,
            0.5 + 0.5 * len(state_to_ea) / float(max(1, len(states))),
        ),
        candidate_slots=payload.get("candidate_slots", {}),
    )


def analyze_function(function_ea):
    func = ida_funcs.get_func(function_ea)
    if not func:
        raise RuntimeError("address is not inside a function")

    blocks, by_start = collect_blocks(func)
    (
        state_key,
        entries,
        all_writes,
        dispatcher,
        indegree,
        dispatcher_fingerprint,
    ) = detect_cff_layout(blocks)
    state_mcode_key = state_slot_microcode_key(state_key)
    if state_mcode_key is None:
        raise RuntimeError("state slot is not a simple [base,#offset] address")

    entry_constants = collect_entry_constants(func, dispatcher)
    pre_dispatch_writes = collect_pre_dispatch_state_writes(
        func, dispatcher.start_ea, state_key
    )
    initial_state = (
        int(pre_dispatch_writes[-1][1]) & 0xFFFFFFFF
        if pre_dispatch_writes
        else None
    )
    state_values = {value for _ea, value, _block in entries}
    if initial_state is not None:
        state_values.add(initial_state)
    states = tuple(sorted(state_values))

    if len(states) < MIN_STATES and not dispatcher_fingerprint:
        raise RuntimeError("too few state constants")
    if indegree < MIN_DISPATCHER_INDEGREE:
        raise RuntimeError("no high-confidence dispatcher")

    state_to_ea = {}
    state_loop_ea = {}
    state_exit_ea = {}
    state_reasons = {}
    state_entry_regs = {}
    for state in states:
        target, reason, regs = resolve_case_details(
            state, dispatcher, by_start, state_key, entry_constants
        )
        state_reasons[state] = reason
        if reason in ("case", "exit"):
            state_entry_regs[state] = dispatcher_liveout(
                regs, entry_constants
            )
        if target is not None and reason == "case":
            state_to_ea[state] = target
        elif target is not None and reason == "loop":
            state_loop_ea[state] = target
        elif target is not None and reason == "exit":
            state_exit_ea[state] = target

    resolved_ratio = len(state_to_ea) / float(max(1, len(states)))
    confidence = min(
        1.0,
        0.30
        + min(0.25, len(states) / 256.0)
        + min(0.20, indegree / 256.0)
        + 0.25 * resolved_ratio,
    )
    minimum_cases = min(4, max(2, (len(states) + 1) // 2))
    resolved_or_exit = len(state_to_ea) + len(state_exit_ea)
    if not dispatcher_fingerprint and (
        resolved_or_exit < minimum_cases
        or (resolved_or_exit / float(max(1, len(states)))) < 0.20
    ):
        raise RuntimeError("state-to-case resolution confidence is too low")

    candidate_slots = {}
    for key, values in all_writes.items():
        candidate_slots[key] = {
            "writes": len(values),
            "distinct_values": len({value for _ea, value, _block in values}),
        }

    return CFFAnalysis(
        function_ea=func.start_ea,
        function_end=func.end_ea,
        block_count=len(blocks),
        state_key=state_key,
        state_mcode_key=state_mcode_key,
        dispatcher_ea=dispatcher.start_ea,
        dispatcher_indegree=indegree,
        states=states,
        state_to_ea=state_to_ea,
        state_loop_ea=state_loop_ea,
        state_exit_ea=state_exit_ea,
        state_reasons=state_reasons,
        state_entry_regs=state_entry_regs,
        entry_constants=entry_constants,
        initial_state=initial_state,
        confidence=confidence,
        candidate_slots=candidate_slots,
    )


def resolve_additional_states(analysis, values):
    """
    Enrich an existing analysis with state constants recovered from microcode.

    The assembly-only scanner cannot see constants selected in separate arm
    blocks and written by a shared join. The microcode pass discovers those
    constants; this function sends them through the already identified
    dispatcher and adds the resulting case entries.
    """
    missing = sorted(
        {
            int(value) & 0xFFFFFFFF
            for value in values
            if (int(value) & 0xFFFFFFFF) not in analysis.state_reasons
        }
    )
    if not missing:
        return {"tested": 0, "resolved": 0}

    func = ida_funcs.get_func(analysis.function_ea)
    if not func:
        raise RuntimeError("analysis function no longer exists")
    blocks, by_start = collect_blocks(func)
    dispatcher = by_start.get(analysis.dispatcher_ea)
    if dispatcher is None:
        raise RuntimeError("dispatcher basic block disappeared")
    entry_constants = collect_entry_constants(func, dispatcher)

    resolved = 0
    for state in missing:
        target, reason, regs = resolve_case_details(
            state,
            dispatcher,
            by_start,
            analysis.state_key,
            entry_constants,
        )
        analysis.state_reasons[state] = reason
        if reason in ("case", "exit"):
            analysis.state_entry_regs[state] = dispatcher_liveout(
                regs, entry_constants
            )
        if target is not None and reason == "case":
            analysis.state_to_ea[state] = target
            resolved += 1
        elif target is not None and reason == "loop":
            analysis.state_loop_ea[state] = target
        elif target is not None and reason == "exit":
            analysis.state_exit_ea[state] = target
    analysis.states = tuple(
        sorted(set(analysis.states).union(missing))
    )
    return {"tested": len(missing), "resolved": resolved}


def resolve_loop_states(analysis):
    """Populate repeated-dispatcher block EAs for known loop/trap states."""
    pending = sorted(
        state
        for state, reason in analysis.state_reasons.items()
        if reason == "loop" and state not in analysis.state_loop_ea
    )
    if not pending:
        return 0
    func = ida_funcs.get_func(analysis.function_ea)
    blocks, by_start = collect_blocks(func)
    dispatcher = by_start.get(analysis.dispatcher_ea)
    if dispatcher is None:
        return 0
    entry_constants = collect_entry_constants(func, dispatcher)
    resolved = 0
    for state in pending:
        target, reason = resolve_case(
            state,
            dispatcher,
            by_start,
            analysis.state_key,
            entry_constants,
        )
        if target is not None and reason == "loop":
            analysis.state_loop_ea[state] = target
            resolved += 1
    return resolved


def retry_unresolved_states(analysis):
    """Retry states that may become resolvable as the emulator improves."""
    retryable = {
        "ambiguous-successors",
        "unknown-condition",
        "limit",
    }
    pending = sorted(
        state
        for state, reason in analysis.state_reasons.items()
        if reason in retryable
    )
    if not pending:
        return {"tested": 0, "resolved": 0}
    func = ida_funcs.get_func(analysis.function_ea)
    blocks, by_start = collect_blocks(func)
    dispatcher = by_start.get(analysis.dispatcher_ea)
    if dispatcher is None:
        return {"tested": 0, "resolved": 0}
    entry_constants = collect_entry_constants(func, dispatcher)
    resolved = 0
    for state in pending:
        target, reason, regs = resolve_case_details(
            state,
            dispatcher,
            by_start,
            analysis.state_key,
            entry_constants,
        )
        analysis.state_reasons[state] = reason
        if reason in ("case", "exit"):
            analysis.state_entry_regs[state] = dispatcher_liveout(
                regs, entry_constants
            )
        if target is not None and reason == "case":
            analysis.state_to_ea[state] = target
            resolved += 1
        elif target is not None and reason == "loop":
            analysis.state_loop_ea[state] = target
        elif target is not None and reason == "exit":
            analysis.state_exit_ea[state] = target
    return {"tested": len(pending), "resolved": resolved}


def populate_state_entry_regs(analysis):
    """Backfill dispatcher live-outs for reports/caches from older versions."""
    pending = sorted(
        state
        for state, reason in analysis.state_reasons.items()
        if reason in ("case", "exit")
        and state not in analysis.state_entry_regs
    )
    if not pending:
        return 0
    func = ida_funcs.get_func(analysis.function_ea)
    if not func:
        return 0
    blocks, by_start = collect_blocks(func)
    dispatcher = by_start.get(analysis.dispatcher_ea)
    if dispatcher is None:
        return 0
    entry_constants = collect_entry_constants(func, dispatcher)
    populated = 0
    for state in pending:
        _target, reason, regs = resolve_case_details(
            state,
            dispatcher,
            by_start,
            analysis.state_key,
            entry_constants,
        )
        if reason in ("case", "exit"):
            analysis.state_entry_regs[state] = dispatcher_liveout(
                regs, entry_constants
            )
            populated += 1
    return populated


def populate_initial_state(analysis):
    """Recover and re-resolve the pre-dispatch state for old/new caches."""
    changed = False
    func = ida_funcs.get_func(analysis.function_ea)
    if not func:
        return False
    if analysis.initial_state is None:
        try:
            candidates = collect_pre_dispatch_state_writes(
                func, analysis.dispatcher_ea, analysis.state_key
            )
        except Exception:
            candidates = []
        if not candidates:
            try:
                blocks, _by_start = collect_blocks(func)
                all_writes = collect_constant_writes(blocks)
                candidates = [
                    (ea, value)
                    for ea, value, _block_ea in all_writes.get(
                        analysis.state_key, ()
                    )
                    if ea < analysis.dispatcher_ea
                ]
            except Exception:
                return False
        if not candidates:
            return False
        analysis.initial_state = (
            int(max(candidates)[1]) & 0xFFFFFFFF
        )
        changed = True

    # Cached reports created before prologue recovery could contain a stale
    # mapping for this value (typically the shared state-store join rather
    # than the selected case). Resolve it again from the real dispatcher.
    try:
        blocks, by_start = collect_blocks(func)
        dispatcher = by_start.get(analysis.dispatcher_ea)
        if dispatcher is None:
            return changed
        entry_constants = collect_entry_constants(func, dispatcher)
        state = int(analysis.initial_state) & 0xFFFFFFFF
        target, reason, regs = resolve_case_details(
            state,
            dispatcher,
            by_start,
            analysis.state_key,
            entry_constants,
        )
        old = (
            analysis.state_reasons.get(state),
            analysis.state_to_ea.get(state),
            analysis.state_loop_ea.get(state),
            analysis.state_exit_ea.get(state),
        )
        analysis.state_to_ea.pop(state, None)
        analysis.state_loop_ea.pop(state, None)
        analysis.state_exit_ea.pop(state, None)
        analysis.state_entry_regs.pop(state, None)
        analysis.state_reasons[state] = reason
        if reason in ("case", "exit"):
            analysis.state_entry_regs[state] = dispatcher_liveout(
                regs, entry_constants
            )
        if target is not None and reason == "case":
            analysis.state_to_ea[state] = target
        elif target is not None and reason == "loop":
            analysis.state_loop_ea[state] = target
        elif target is not None and reason == "exit":
            analysis.state_exit_ea[state] = target
        analysis.states = tuple(
            sorted(set(analysis.states).union((state,)))
        )
        new = (
            analysis.state_reasons.get(state),
            analysis.state_to_ea.get(state),
            analysis.state_loop_ea.get(state),
            analysis.state_exit_ea.get(state),
        )
        changed = changed or old != new
    except Exception:
        pass
    return changed


def analysis_to_dict(analysis):
    return {
        "function_ea": analysis.function_ea,
        "function_end": analysis.function_end,
        "block_count": analysis.block_count,
        "state_key": normalize_memory_key(analysis.state_key),
        "state_mcode_key": list(analysis.state_mcode_key),
        "dispatcher_ea": analysis.dispatcher_ea,
        "dispatcher_indegree": analysis.dispatcher_indegree,
        "states": list(analysis.states),
        "state_to_ea": {
            str(key): value for key, value in analysis.state_to_ea.items()
        },
        "state_loop_ea": {
            str(key): value for key, value in analysis.state_loop_ea.items()
        },
        "state_exit_ea": {
            str(key): value for key, value in analysis.state_exit_ea.items()
        },
        "state_reasons": {
            str(key): value for key, value in analysis.state_reasons.items()
        },
        "state_entry_regs": {
            str(state): {
                str(reg): int(value)
                for reg, value in registers.items()
            }
            for state, registers in analysis.state_entry_regs.items()
        },
        "entry_constants": analysis.entry_constants,
        "initial_state": analysis.initial_state,
        "confidence": analysis.confidence,
        "candidate_slots": analysis.candidate_slots,
    }


def analysis_from_dict(payload):
    return CFFAnalysis(
        function_ea=int(payload["function_ea"]),
        function_end=int(payload["function_end"]),
        block_count=int(payload["block_count"]),
        state_key=normalize_memory_key(payload["state_key"]),
        state_mcode_key=tuple(
            int(value) for value in payload["state_mcode_key"]
        ),
        dispatcher_ea=int(payload["dispatcher_ea"]),
        dispatcher_indegree=int(payload["dispatcher_indegree"]),
        states=tuple(int(value) for value in payload["states"]),
        state_to_ea={
            int(key): int(value)
            for key, value in payload["state_to_ea"].items()
        },
        state_loop_ea={
            int(key): int(value)
            for key, value in payload.get("state_loop_ea", {}).items()
        },
        state_exit_ea={
            int(key): int(value)
            for key, value in payload.get("state_exit_ea", {}).items()
        },
        state_reasons={
            int(key): value
            for key, value in payload["state_reasons"].items()
        },
        state_entry_regs={
            int(state): {
                str(reg): int(value)
                for reg, value in registers.items()
            }
            for state, registers in payload.get(
                "state_entry_regs", {}
            ).items()
        },
        entry_constants=payload.get("entry_constants", {}),
        initial_state=(
            int(payload["initial_state"])
            if payload.get("initial_state") is not None
            else None
        ),
        confidence=float(payload.get("confidence", 0.0)),
        candidate_slots=payload.get("candidate_slots", {}),
    )
