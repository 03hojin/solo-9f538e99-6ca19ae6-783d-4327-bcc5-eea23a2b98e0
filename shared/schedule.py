from __future__ import annotations

from typing import Any

from .config import (
    NEXT_PHASE,
    PHASE_ORIGINAL,
    PHASE_PREPUBLISHED,
    PHASE_RETIRED,
    PHASE_SWAPPED,
    SAFETY_MARGIN,
)


def minimum_rollover_seconds(dnskey_ttl: int, a_ttl: int, margin: int = SAFETY_MARGIN) -> int:
    """Minimum deadline budget when prepublish is effective immediately."""
    return int(dnskey_ttl) + int(a_ttl) + 2 * int(margin)


def initial_timing_check(
    now: int,
    dnskey_ttl: int,
    a_ttl: int,
    retire_seconds: int,
    margin: int = SAFETY_MARGIN,
) -> dict[str, Any]:
    required = minimum_rollover_seconds(dnskey_ttl, a_ttl, margin)
    deadline = int(now) + int(retire_seconds)
    schedule = {
        "prepublish_at": int(now),
        "swap_earliest_at": int(now) + int(dnskey_ttl) + margin,
        "retire_earliest_at": int(now) + int(dnskey_ttl) + int(a_ttl) + 2 * margin,
        "deadline_at": deadline,
        "required_seconds": required,
    }
    if int(retire_seconds) < required:
        schedule.update(
            feasible=False,
            reason=(
                f"撤旧期限 {retire_seconds}s 小于安全换钥所需 "
                f"DNSKEY TTL({dnskey_ttl}) + A TTL({a_ttl}) + 两个边界余量 "
                f"{2 * margin}s = {required}s；原区保持不变。"
            ),
        )
    else:
        schedule.update(feasible=True, reason=None)
    return schedule


def assess_next_action(
    phase: str,
    now: int,
    first_effective: dict[str, int],
    plan: dict[str, Any],
    margin: int = SAFETY_MARGIN,
) -> dict[str, Any]:
    """Return whether the orchestrator may publish the next phase.

    The calculation uses the authority's persisted *actual* first-effective
    drill time.  A phase that became effective once is never restarted.
    """
    dnskey_ttl = int(plan["dnskey_ttl"])
    a_ttl = int(plan["a_ttl"])
    deadline = int(plan["deadline_drill"])
    result: dict[str, Any] = {
        "phase": phase,
        "next_phase": NEXT_PHASE.get(phase),
        "now": int(now),
        "deadline": deadline,
        "earliest_at": None,
        "may_publish": False,
        "action": "idle",
        "hold_reason": None,
        "waiting_reason": None,
        "late": False,
    }

    if phase == PHASE_RETIRED:
        result["action"] = "complete"
        return result

    if phase == PHASE_ORIGINAL:
        required = minimum_rollover_seconds(dnskey_ttl, a_ttl, margin)
        result["earliest_at"] = int(now)
        if int(now) + required > deadline:
            result["action"] = "hold_deadline"
            result["hold_reason"] = (
                f"从当前演练时刻起完成安全撤旧至少还需 {required}s，"
                f"晚于撤旧期限 {deadline}；保持 {phase}，不再发布。"
            )
            return result
        result.update(may_publish=True, action="publish", publish_phase=PHASE_PREPUBLISHED)
        return result

    if phase == PHASE_PREPUBLISHED:
        t1 = int(first_effective[PHASE_PREPUBLISHED])
        earliest_swap = t1 + dnskey_ttl + margin
        result["earliest_at"] = earliest_swap
        if int(now) < earliest_swap:
            result["action"] = "wait"
            result["waiting_reason"] = (
                f"等待旧 DNSKEY 缓存到期：{earliest_swap - int(now)}s "
                f"后才可把 A/RRSIG 切到新 ZSK。"
            )
            return result

        # If swapped becomes effective at `now`, old A/RRSIG may remain cached
        # for A TTL plus the boundary margin.
        earliest_retire_from_now = int(now) + a_ttl + margin
        if earliest_retire_from_now > deadline:
            result["action"] = "hold_deadline"
            result["hold_reason"] = (
                f"现在切换后，安全撤旧最早也要到 {earliest_retire_from_now}，"
                f"晚于撤旧期限 {deadline}；保持 {phase}，不切换 A/RRSIG。"
            )
            return result
        result.update(may_publish=True, action="publish", publish_phase=PHASE_SWAPPED)
        return result

    if phase == PHASE_SWAPPED:
        t2 = int(first_effective[PHASE_SWAPPED])
        earliest_retire = t2 + a_ttl + margin
        result["earliest_at"] = earliest_retire
        if int(now) < earliest_retire:
            result["action"] = "wait"
            result["waiting_reason"] = (
                f"等待含旧 ZSK 签名的 A/RRSIG 缓存到期：{earliest_retire - int(now)}s "
                f"后才可删除旧 ZSK DNSKEY。"
            )
            return result
        if earliest_retire > deadline:
            result["action"] = "hold_deadline"
            result["hold_reason"] = (
                f"旧签名缓存到 {earliest_retire} 才安全到期，晚于撤旧期限 "
                f"{deadline}；保持 {phase}，继续保留旧 ZSK。"
            )
            return result
        result.update(may_publish=True, action="publish", publish_phase=PHASE_RETIRED)
        if int(now) > deadline:
            result["late"] = True
        return result

    result["action"] = "error"
    result["hold_reason"] = f"未知阶段：{phase}"
    return result
