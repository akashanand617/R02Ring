"""Fixed-plan CD01 acquisition against the simulated ring (engineer B).

Offline only. Every session runs against tests/fwadapter_fake_ring.py, a model
of the known CD01 handler; no BLE stack is imported and no device is touched.
Each fault must end the session with a typed refusal, an exact number of CD01
writes, no further write (no retry) and no PartitionDump/ReadResult (no artifact).
"""

from __future__ import annotations

import asyncio
import dataclasses
import json

import pytest

from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import FakeRing, FaultPlan, protected_trees_unchanged  # noqa: F401
from whip import protocol
from whip.fwadapter import acquire
from whip.fwadapter import contracts as c
from whip.fwadapter import partition as part
from whip.fwadapter.contracts import ReadPlan, Refusal, RefusalCode

PAYLOAD = bytes((i * 7 + 3) & 0xFF for i in range(200))
VALID = fr.synthetic_partition(PAYLOAD)
STALE = fr.synthetic_partition(PAYLOAD, flags=0x0981, sha_valid=False)
BUDGET = part.partition_budget(len(PAYLOAD))          # 222 + 15
HEADER_PASS = acquire.HEADER_PASS_REQUESTS            # 74
FIRST_PAYLOAD = 2 * HEADER_PASS                       # CD index of the first payload read
MID_PAYLOAD = FIRST_PAYLOAD + 5
FAST = {"timeout": 0.05}


def _session(faults: FaultPlan = FaultPlan(), partition: bytes = VALID, **kwargs):
    ring = FakeRing(fr.partition_memory(partition), faults=faults)
    return ring, fr.partition_session(ring, **kwargs)


def _assert_aborted(ring: FakeRing, outcome, code: RefusalCode, writes: int) -> Refusal:
    assert outcome.result is None, "an aborted session must not yield a dump"
    assert isinstance(outcome.error, Refusal), outcome.error
    assert outcome.error.code is code, outcome.error
    assert outcome.error.not_done
    assert len(ring.cd_reads) == writes
    reader = outcome.reader
    assert reader.poisoned and reader.closed and reader.allowed_reads() == frozenset()
    assert ring.only_cd01_and_battery() and ring.violations == []
    assert ring.start_notify_calls == [fr.UART_TX] and ring.battery_queries == 0
    with pytest.raises(Refusal):                   # no retry on the poisoned reader
        asyncio.run(reader.read_batch((acquire.FIRST_REQUEST,)))
    assert len(ring.cd_reads) == writes
    assert not any(row["kind"] in ("partition_complete", "read_plan_complete") for row in outcome.rows)
    return outcome.error


# -- the fixed plan ------------------------------------------------------------------
def test_header_chunks_and_budget_follow_the_design():
    assert len(acquire.HEADER_CHUNKS) == 74
    assert acquire.HEADER_CHUNKS[0] == (0x826000, 14) and acquire.HEADER_CHUNKS[-1] == (0x8263FE, 2)
    assert sum(n for _, n in acquire.HEADER_CHUNKS) == 0x400
    assert acquire.partition_budget(136912) == 10002 and acquire.MAX_PARTITION_BUDGET == 10682
    assert acquire.read_packet(0x826000, 14).hex() == "cd010e008260000000000000000000be"
    for bad in ((0x826000, 0), (0x826000, 15), (-1, 4), (0x1_0000_0000, 1), (True, 1)):
        with pytest.raises(ValueError):
            acquire.read_packet(*bad)


@pytest.mark.parametrize("batch_size,payload_length", [(1, 200), (3, 196), (8, 200), (8, 16), (5, 211)])
def test_complete_session_sends_exactly_the_budget_and_returns_a_consistent_dump(batch_size, payload_length):
    payload = bytes((i * 13) & 0xFF for i in range(payload_length))
    partition = fr.synthetic_partition(payload)
    ring, outcome = _session(partition=partition, batch_size=batch_size)
    assert outcome.error is None
    dump = outcome.result
    assert dump.partition == partition and dump.requests == part.partition_budget(payload_length)
    assert len(ring.cd_reads) == dump.requests and dump.batch_size == batch_size
    assert dump.header_sha_valid and dump.headers_equal and dump.quarantined == 0
    assert part.dump_problems(dump) == []
    expected = (list(acquire.HEADER_CHUNKS) * 2 + list(acquire.chunks(c.APP_PAYLOAD_ADDRESS, payload_length))
                + list(acquire.HEADER_CHUNKS))
    assert ring.cd_reads == expected
    assert outcome.reader.closed and outcome.reader.allowed_reads() == frozenset()
    assert ring.only_cd01_and_battery() and ring.violations == [] and ring.unmapped == []
    heads = acquire.verify_transcript(json.dumps(row, sort_keys=True, separators=(",", ":"))
                                      for row in outcome.rows)
    assert dump.transcript_sha256 in heads


def test_first_request_and_both_header_passes_are_sent_one_at_a_time_even_when_batching():
    ring, outcome = _session(batch_size=8)
    assert outcome.error is None
    cd_events = [e for e in ring.events if e[0] in ("write", "deliver")]
    header = cd_events[:2 * FIRST_PAYLOAD]
    assert header == [x for i in range(FIRST_PAYLOAD) for x in (("write", i), ("deliver", 0xCD))]
    payload = cd_events[2 * FIRST_PAYLOAD:2 * FIRST_PAYLOAD + 16]
    assert [e[0] for e in payload[:8]] == ["write"] * 8, "payload reads are batched"


def test_header_only_session_reads_two_equal_passes_and_nothing_else():
    ring = FakeRing(fr.partition_memory(STALE))
    outcome = fr.run_session(ring, acquire.collect_header)
    assert outcome.error is None and outcome.result == STALE[:0x400]
    assert ring.cd_reads == list(acquire.HEADER_CHUNKS) * 2
    assert outcome.reader.closed


# -- first reply outcomes (7.2) ---------------------------------------------------------
@pytest.mark.parametrize("faults,code", [
    (FaultPlan(all_zero=frozenset({0})), RefusalCode.ACQ_TEMPLATE),
    (FaultPlan(wrong_command={0: 0xCE}), RefusalCode.ACQ_POISON),
    (FaultPlan(drop=frozenset({0})), RefusalCode.ACQ_POISON),
    (FaultPlan(duplicate=frozenset({0})), RefusalCode.ACQ_POISON),
    (FaultPlan(bad_checksum=frozenset({0})), RefusalCode.ACQ_POISON),
    (FaultPlan(foreign=((0, bytes(protocol.make_packet(0xA1, b"\x03\x01\x02"))),)), RefusalCode.ACQ_POISON),
    (FaultPlan(status_73=((0, 0x0C),)), RefusalCode.ACQ_POISON),
])
def test_first_reply_must_be_exactly_one_template_matching_cd_reply(faults, code):
    ring, outcome = _session(faults, **FAST)
    error = _assert_aborted(ring, outcome, code, writes=1)
    assert ring.cd_reads == [acquire.FIRST_REQUEST]
    assert "no further request" in error.not_done


def test_all_zero_first_reply_is_named_as_a_non_copying_handler():
    ring, outcome = _session(FaultPlan(all_zero=frozenset({0})))
    error = _assert_aborted(ring, outcome, RefusalCode.ACQ_TEMPLATE, writes=1)
    assert "all-zero" in error.detail["problem"]


@pytest.mark.parametrize("faults,spacing", [
    (FaultPlan(duplicate=frozenset({BUDGET - 1})), 0.0),
    (FaultPlan(late_copy={BUDGET - 1: 0.002}), 0.01),
    (FaultPlan(foreign=((BUDGET - 1, bytes(protocol.make_packet(0x73, b"\x05"))),)), 0.0),
])
@pytest.mark.parametrize("batch_size", [1, 8])
def test_traffic_after_the_very_last_reply_still_aborts(faults, spacing, batch_size):
    ring, outcome = _session(faults, batch_size=batch_size, spacing=spacing)
    _assert_aborted(ring, outcome, RefusalCode.ACQ_POISON, writes=BUDGET)


def test_traffic_after_the_last_read_plan_reply_yields_no_result():
    plan = _plan()
    ring = FakeRing(fr.partition_memory(VALID), faults=FaultPlan(duplicate=frozenset({1})))
    outcome = fr.run_session(ring, lambda reader: acquire.execute_read_plan(reader, plan))
    assert outcome.result is None and outcome.error.code is RefusalCode.ACQ_POISON
    assert len(ring.cd_reads) == 2


@pytest.mark.parametrize("mutation", ["magic", "type", "uuid0", "oversized", "undersized"])
def test_first_reply_template_mismatch_stops_after_one_request(mutation):
    partition = bytearray(VALID)
    if mutation == "magic":
        partition[1] = 0x01
    elif mutation == "type":
        partition[5] = 0x28
    elif mutation == "uuid0":
        partition[0x0C] ^= 0xFF
    elif mutation == "oversized":
        partition[8:12] = (c.MAX_PAYLOAD_LENGTH + 14).to_bytes(4, "little")
    elif mutation == "undersized":
        partition[8:12] = (15).to_bytes(4, "little")
    ring, outcome = _session(partition=bytes(partition))
    _assert_aborted(ring, outcome, RefusalCode.ACQ_TEMPLATE, writes=1)


@pytest.mark.parametrize("uuid_byte,writes,code", [(0, 1, RefusalCode.ACQ_TEMPLATE),
                                                    (2, HEADER_PASS, RefusalCode.ACQ_TEMPLATE),
                                                    (15, HEADER_PASS, RefusalCode.ACQ_TEMPLATE)])
def test_wrong_uuid_fault_is_refused_before_any_payload_read(uuid_byte, writes, code):
    ring, outcome = _session(FaultPlan(wrong_uuid=uuid_byte))
    _assert_aborted(ring, outcome, code, writes)


@pytest.mark.parametrize("offset", [0x0E, 0x1B, 0x1C, 0x20, 0x28])
def test_full_header_template_mismatch_stops_before_any_payload_read(offset):
    partition = bytearray(VALID)
    partition[offset] ^= 0x01
    ring, outcome = _session(partition=bytes(partition))
    _assert_aborted(ring, outcome, RefusalCode.ACQ_TEMPLATE, writes=HEADER_PASS)
    assert all(address < c.APP_PAYLOAD_ADDRESS for address, _ in ring.cd_reads)


# -- every fault aborts: no retry, no artifact ---------------------------------------------
@pytest.mark.parametrize("name,faults,writes,kwargs", [
    ("foreign packet mid-read",
     FaultPlan(foreign=((MID_PAYLOAD, bytes(protocol.make_packet(0xA1, b"\x03\x00\x10"))),)), MID_PAYLOAD + 1, {}),
    ("foreign packet mid-header", FaultPlan(foreign=((30, bytes(protocol.make_packet(0x16, b"\x01"))),)), 31, {}),
    ("truncated foreign packet", FaultPlan(foreign=((MID_PAYLOAD, b"\x73\x0c"),)), MID_PAYLOAD + 1, {}),
    ("status 0x73 without quarantine", FaultPlan(status_73=((MID_PAYLOAD, 0x0C),)), MID_PAYLOAD + 1, {}),
    ("timeout mid-payload", FaultPlan(drop=frozenset({MID_PAYLOAD})), MID_PAYLOAD + 1, FAST),
    ("late reply beyond the deadline", FaultPlan(delay={MID_PAYLOAD: 0.5}), MID_PAYLOAD + 1, FAST),
    ("late copy inside the spacing window", FaultPlan(late_copy={MID_PAYLOAD: 0.002}), MID_PAYLOAD + 1,
     {"spacing": 0.01}),
    ("duplicate reply", FaultPlan(duplicate=frozenset({MID_PAYLOAD})), MID_PAYLOAD + 1, {}),
    ("bad checksum", FaultPlan(bad_checksum=frozenset({MID_PAYLOAD})), MID_PAYLOAD + 1, {}),
    ("wrong reply command", FaultPlan(wrong_command={MID_PAYLOAD: 0xCE}), MID_PAYLOAD + 1, {}),
    ("transport write error", FaultPlan(write_error=frozenset({MID_PAYLOAD})), MID_PAYLOAD + 1, {}),
    ("swap at batch 1 stalls", FaultPlan(swap=MID_PAYLOAD), MID_PAYLOAD + 1, FAST),
    ("timeout in the final header pass", FaultPlan(drop=frozenset({BUDGET - 3})), BUDGET - 2, FAST),
])
def test_session_faults_abort_without_retry_or_artifact(name, faults, writes, kwargs):
    ring, outcome = _session(faults, **kwargs)
    _assert_aborted(ring, outcome, RefusalCode.ACQ_POISON, writes)


def test_timeout_inside_a_batch_stops_at_the_batch_already_written():
    ring, outcome = _session(FaultPlan(drop=frozenset({FIRST_PAYLOAD + 2})), batch_size=8, **FAST)
    _assert_aborted(ring, outcome, RefusalCode.ACQ_POISON, writes=FIRST_PAYLOAD + 8)
    # FIFO association: replies after the dropped one shift forward, so exactly
    # one future (the last of the batch) is unanswered when the deadline fires.
    assert any(row["kind"] == "timeout" and row["unanswered"] == 1 and row["batch"] == 8
               for row in outcome.rows)


def test_foreign_packet_inside_a_batch_stops_further_writes():
    faults = FaultPlan(foreign=((FIRST_PAYLOAD + 1, bytes(protocol.make_packet(0x73, b"\x12"))),))
    ring, outcome = _session(faults, batch_size=8)
    _assert_aborted(ring, outcome, RefusalCode.ACQ_POISON, writes=FIRST_PAYLOAD + 8)


@pytest.mark.parametrize("change_pass,writes", [(2, 2 * HEADER_PASS), (3, BUDGET)])
def test_header_changing_between_passes_is_refused(change_pass, writes):
    ring, outcome = _session(FaultPlan(header_change_pass=change_pass, header_change_offset=0x100))
    _assert_aborted(ring, outcome, RefusalCode.ACQ_DISAGREE, writes)


def test_expected_header_from_an_earlier_session_must_match():
    ring, outcome = _session(expected_header_sha256="0" * 64)
    _assert_aborted(ring, outcome, RefusalCode.ACQ_DISAGREE, writes=2 * HEADER_PASS)
    other = bytearray(VALID[:0x400])
    other[0x300] ^= 1
    ring, outcome = _session(expected_header=bytes(other))
    _assert_aborted(ring, outcome, RefusalCode.ACQ_DISAGREE, writes=2 * HEADER_PASS)


def test_payload_sha_mismatch_with_the_expected_witness_aborts_after_the_full_read():
    ring, outcome = _session(partition=STALE, expected_payload_sha256="0" * 64)
    error = _assert_aborted(ring, outcome, RefusalCode.ACQ_DISAGREE, writes=BUDGET)
    assert error.detail["payload_sha256"] == part.parse_partition(STALE).payload_sha256
    ring, outcome = _session(partition=STALE,
                             expected_payload_sha256=part.parse_partition(STALE).payload_sha256)
    assert outcome.error is None and outcome.result.header_sha_valid is False


@pytest.mark.parametrize("faults,batch_size", [
    (FaultPlan(flip_bit=(MID_PAYLOAD, 3)), 1),
    (FaultPlan(swap=FIRST_PAYLOAD + 2), 8),
    (FaultPlan(all_zero=frozenset({MID_PAYLOAD})), 1),
])
def test_silent_corruption_or_reorder_never_authenticates(faults, batch_size):
    ring, outcome = _session(faults, batch_size=batch_size)
    assert outcome.error is None
    dump = outcome.result
    assert dump.partition != VALID and dump.header_sha_valid is False
    with pytest.raises(Refusal) as unauth:
        part.authenticate(dump)
    assert unauth.value.code is RefusalCode.ACQ_UNAUTH
    honest = _session()[1].result
    with pytest.raises(Refusal) as disagree:
        part.authenticate(dump, honest)
    assert disagree.value.code is RefusalCode.ACQ_DISAGREE
    ring, outcome = _session(faults, batch_size=batch_size,
                             expected_payload_sha256=part.parse_partition(VALID).payload_sha256)
    _assert_aborted(ring, outcome, RefusalCode.ACQ_DISAGREE, writes=BUDGET)


def test_reorder_across_different_read_lengths_is_caught_by_the_padding_rule():
    payload = bytes((i * 5 + 1) & 0xFF or 1 for i in range(14 * 9 + 2))
    partition = fr.synthetic_partition(payload)
    last_full = FIRST_PAYLOAD + 8
    ring, outcome = _session(FaultPlan(swap=last_full), partition=partition, batch_size=8)
    _assert_aborted(ring, outcome, RefusalCode.ACQ_POISON, writes=FIRST_PAYLOAD + 10)
    assert any(row.get("problem") == "nonzero padding beyond the requested length"
               for row in outcome.rows)


# -- status quarantine (explicit opt-in only) ------------------------------------------------
def test_named_status_subtype_is_quarantined_without_consuming_a_read_slot():
    faults = FaultPlan(status_73=((10, 0x0C), (MID_PAYLOAD, 0x0C), (BUDGET - 1, 0x0C)))
    ring, outcome = _session(faults, quarantine=frozenset({0x0C}), batch_size=8)
    assert outcome.error is None
    dump = outcome.result
    assert dump.partition == VALID and dump.quarantined == 3 and dump.requests == BUDGET
    quarantined = [row for row in outcome.rows if row["kind"] == "quarantined_status"]
    assert len(quarantined) == 3
    for row in quarantined:
        assert row["status_subtype"] == 0x0C and row["read_slot_consumed"] is False
        assert row["payload_saved"] is False and "packet" not in row
        assert "414243" not in json.dumps(row)


@pytest.mark.parametrize("name,faults,quarantine,max_quarantine,writes", [
    ("other subtype", FaultPlan(status_73=((MID_PAYLOAD, 0x12),)), frozenset({0x0C}), 64, MID_PAYLOAD + 1),
    ("overflow", FaultPlan(status_73=tuple((FIRST_PAYLOAD + i, 0x0C) for i in range(3))),
     frozenset({0x0C}), 2, FIRST_PAYLOAD + 3),
    ("invalid checksum status", FaultPlan(foreign=((MID_PAYLOAD, fr.status_packet(0x0C)[:-1] + b"\x00"),)),
     frozenset({0x0C}), 64, MID_PAYLOAD + 1),
    ("idle status before the first request", FaultPlan(on_subscribe=(fr.status_packet(0x0C),)),
     frozenset(), 64, 1),
])
def test_status_notifications_outside_the_quarantine_abort(name, faults, quarantine, max_quarantine, writes):
    ring, outcome = _session(faults, quarantine=quarantine, max_quarantine=max_quarantine)
    _assert_aborted(ring, outcome, RefusalCode.ACQ_POISON, writes)


@pytest.mark.parametrize("bad", [frozenset({256}), {0x0C}, frozenset({-1})])
def test_quarantine_must_be_an_explicit_frozenset_of_subtype_bytes(bad):
    with pytest.raises(ValueError):
        fr.make_reader(FakeRing({}), quarantine=bad)


# -- budget and allowlist ------------------------------------------------------------------
def test_budget_plus_one_cannot_be_sent():
    ring = FakeRing(fr.partition_memory(VALID))

    async def collect(reader):
        reader.allow(frozenset({acquire.FIRST_REQUEST}))
        reader.limit(2)
        await reader.read_batch((acquire.FIRST_REQUEST,))
        await reader.read_batch((acquire.FIRST_REQUEST,))
        await reader.read_batch((acquire.FIRST_REQUEST,))

    outcome = fr.run_session(ring, collect)
    assert isinstance(outcome.error, Refusal) and outcome.error.code is RefusalCode.ACQ_BUDGET
    assert len(ring.cd_reads) == 2 and outcome.reader.poisoned


def test_partition_session_budget_is_fixed_before_the_first_write_and_only_shrinks():
    ring = FakeRing(fr.partition_memory(VALID))

    async def collect(reader):
        reader.allow(frozenset({acquire.FIRST_REQUEST}))
        reader.limit(5)
        reader.limit(4)
        with pytest.raises(Refusal):
            reader.limit(6)

    assert fr.run_session(ring, collect).error is None
    ring = FakeRing(fr.partition_memory(VALID))

    async def unbudgeted(reader):
        reader.allow(frozenset({acquire.FIRST_REQUEST}))
        await reader.read_batch((acquire.FIRST_REQUEST,))

    outcome = fr.run_session(ring, unbudgeted)
    assert outcome.error.code is RefusalCode.ACQ_BUDGET and ring.cd_reads == []


def test_allowlist_is_fixed_before_the_first_write_and_never_grows():
    ring = FakeRing(fr.partition_memory(VALID))

    async def collect(reader):
        reader.allow(frozenset(acquire.HEADER_CHUNKS))
        reader.limit(3)
        await reader.read_batch((acquire.FIRST_REQUEST,))
        reader.allow(frozenset({acquire.FIRST_REQUEST}))
        reader.allow(frozenset({(c.APP_PAYLOAD_ADDRESS, 14)}))

    outcome = fr.run_session(ring, collect)
    assert outcome.error.code is RefusalCode.ACQ_PLAN and len(ring.cd_reads) == 1
    assert outcome.reader.poisoned


@pytest.mark.parametrize("request_", [
    (c.APP_PAYLOAD_ADDRESS, 14), (c.APP_PARTITION_ADDRESS + 1, 14), (c.APP_PARTITION_ADDRESS, 13),
    (0x80D000, 14), (0x200000, 1), [c.APP_PARTITION_ADDRESS, 14], (c.APP_PARTITION_ADDRESS, 14.0),
])
def test_reads_outside_the_fixed_plan_are_refused_before_any_write(request_):
    ring = FakeRing(fr.partition_memory(VALID))

    async def collect(reader):
        reader.allow(frozenset(acquire.HEADER_CHUNKS))
        reader.limit(10)
        await reader.read_batch((request_,))

    outcome = fr.run_session(ring, collect)
    assert outcome.error.code is RefusalCode.ACQ_PLAN and ring.cd_reads == []
    assert outcome.reader.poisoned


def test_a_reader_serves_exactly_one_plan():
    ring = FakeRing(fr.partition_memory(VALID))

    async def twice(reader):
        await acquire.collect_header(reader)
        await acquire.collect_partition(reader, ring=ring.dis)

    outcome = fr.run_session(ring, twice)
    assert outcome.error.code is RefusalCode.ACQ_PLAN
    assert len(ring.cd_reads) == 2 * HEADER_PASS


def test_payload_reads_never_exceed_the_header_declared_length():
    payload = bytes(range(100))
    partition = fr.synthetic_partition(payload)
    memory = fr.partition_memory(partition + b"\xAA" * 0x200)
    ring = FakeRing(memory)
    outcome = fr.partition_session(ring)
    assert outcome.error is None and outcome.result.partition == partition
    assert max(a + n for a, n in ring.cd_reads) == c.APP_PAYLOAD_ADDRESS + len(payload)


# -- identity gate ------------------------------------------------------------------------
@pytest.mark.parametrize("override", [
    {"address": "FAKE-OTHER"}, {"name": "COLMI R02_D508"}, {"name": None},
    {"hardware": "RT12COL_V1.0"}, {"hardware": None}, {"firmware": "RT02CR_3.12.02_260824"},
    {"firmware": None}, {"firmware": "RT02CR_3.12.92_260428 "},
])
def test_identity_gate_requires_every_exact_field(override):
    observed = FakeRing({}).device_info(**override)
    with pytest.raises(Refusal) as refused:
        acquire.check_identity(address=fr.D507.address, name_suffix="R02_D507", hardware="RT02CR_V3.1",
                               firmware="RT02CR_3.12.92_260428", observed=observed)
    assert refused.value.code is RefusalCode.ACQ_IDENTITY


def test_identity_gate_returns_the_observed_ring_and_rejects_loose_expectations():
    ring = acquire.check_identity(address=fr.D507.address, name_suffix="R02_D507",
                                  hardware="RT02CR_V3.1", firmware="RT02CR_3.12.92_260428",
                                  observed=FakeRing({}).device_info())
    assert ring == fr.D507
    for bad in ("", " R02_D507", None):
        with pytest.raises(Refusal):
            acquire.check_identity(address=fr.D507.address, name_suffix=bad, hardware="RT02CR_V3.1",
                                   firmware="RT02CR_3.12.92_260428", observed=FakeRing({}).device_info())


# -- read plans (7.5) -----------------------------------------------------------------------
CHIP_ID_ADDRESS = 0x20BD98


def _plan(**overrides) -> ReadPlan:
    fields = {"purpose": "post-flash-fingerprint", "ring": fr.D507,
              "reads": ((0x826450, 14), (0x826460, 4)), "repeats": 1,
              "expect_target": (None, None), "expect_base": (None, None)}
    fields.update(overrides)
    return ReadPlan(**fields)


@pytest.mark.parametrize("overrides", [
    {"reads": ((CHIP_ID_ADDRESS, 1),), "expect_target": (None,), "expect_base": (None,)},
    {"reads": ((0x826450, 15),), "expect_target": (None,), "expect_base": (None,)},
    {"reads": ((0x826450, 0),), "expect_target": (None,), "expect_base": (None,)},
    {"reads": tuple((0x826450 + i, 1) for i in range(129)), "expect_target": (None,) * 129,
     "expect_base": (None,) * 129},
    {"reads": (), "expect_target": (), "expect_base": ()},
    {"reads": ((0x80D000, 4),), "expect_target": (None,), "expect_base": (None,)},
    {"reads": ((0x849FFE, 4),), "expect_target": (None,), "expect_base": (None,)},
    {"reads": ((0x825FFF, 2),), "expect_target": (None,), "expect_base": (None,)},
    {"reads": ((0x40000000, 4),), "expect_target": (None,), "expect_base": (None,)},
    {"reads": ((True, 1),), "expect_target": (None,), "expect_base": (None,)},
    {"repeats": 3}, {"repeats": 0}, {"purpose": "flash"}, {"schema": "whip.fwadapter.readplan.v0"},
    {"expect_target": (None,)}, {"expect_base": ("00" * 14, "AABBCCDD")},
    {"expect_target": ("00" * 13, None)}, {"ring": dataclasses.replace(fr.D507, name="")},
    {"purpose": "chip-id-attestation", "reads": tuple((CHIP_ID_ADDRESS + i, 1) for i in range(5)),
     "expect_target": (None,) * 5, "expect_base": (None,) * 5},
])
def test_read_plans_outside_the_executor_rules_are_refused(overrides):
    plan = _plan(**overrides)
    with pytest.raises(Refusal) as refused:
        acquire.validate_read_plan(plan)
    assert refused.value.code is RefusalCode.ACQ_PLAN
    ring = FakeRing(fr.partition_memory(VALID))
    outcome = fr.run_session(ring, lambda reader: acquire.execute_read_plan(reader, plan))
    assert outcome.error.code is RefusalCode.ACQ_PLAN and ring.cd_reads == []


def test_read_plan_json_round_trip_and_wrong_hash_refusal():
    plan = _plan(expect_target=("00" * 14, None))
    obj = acquire.read_plan_to_json(plan)
    assert acquire.read_plan_from_json(json.loads(json.dumps(obj))) == plan
    with pytest.raises(Refusal) as refused:
        acquire.read_plan_from_json(dict(obj, plan_sha256="f" * 64))
    assert refused.value.code is RefusalCode.ACQ_PLAN
    with pytest.raises(Refusal):
        acquire.read_plan_from_json({"purpose": "post-flash-fingerprint"})


def test_fingerprint_plan_executes_in_plan_order_against_the_fake_ring():
    reads = tuple((c.APP_PARTITION_ADDRESS + off, n) for off, n in ((0x400, 14), (0x10, 4), (0x410, 3)))
    plan = _plan(reads=reads, expect_target=(None,) * 3, expect_base=(None,) * 3)
    ring = FakeRing(fr.partition_memory(VALID))
    outcome = fr.run_session(ring, lambda reader: acquire.execute_read_plan(reader, plan), batch_size=2)
    assert outcome.error is None
    result = outcome.result
    assert result.plan_sha256 == plan.sha256() and result.disconnect_confirmed is False
    assert result.replies == tuple(VALID[a - c.APP_PARTITION_ADDRESS:a - c.APP_PARTITION_ADDRESS + n]
                                   for a, n in reads)
    assert ring.cd_reads == list(reads) + [reads[0]] and outcome.reader.closed    # + trailing sentinel
    finished = asyncio.run(acquire.finish_session(ring, result))
    assert finished.disconnect_confirmed is True and not ring.is_connected


def test_attestation_plan_reads_ram_twice_and_requires_equal_passes():
    plan = _plan(purpose="chip-id-attestation", reads=((CHIP_ID_ADDRESS, 1), (0x826450, 2)),
                 repeats=2, expect_target=("23", None), expect_base=("23", None))
    memory = fr.partition_memory(VALID, {CHIP_ID_ADDRESS: b"\x23"})
    ring = FakeRing(memory)
    outcome = fr.run_session(ring, lambda reader: acquire.execute_read_plan(reader, plan))
    assert outcome.error is None and outcome.result.replies[0] == outcome.result.replies[2] == b"\x23"
    assert len(outcome.result.replies) == plan.max_requests() == 4
    ring = FakeRing(memory, faults=FaultPlan(flip_bit=(2, 1)))
    outcome = fr.run_session(ring, lambda reader: acquire.execute_read_plan(reader, plan))
    assert outcome.result is None and outcome.error.code is RefusalCode.ACQ_DISAGREE
    assert len(ring.cd_reads) == 4


def test_read_plan_session_aborts_on_foreign_traffic_without_a_result():
    plan = _plan()
    ring = FakeRing(fr.partition_memory(VALID), faults=FaultPlan(status_73=((1, 0x0C),)))
    outcome = fr.run_session(ring, lambda reader: acquire.execute_read_plan(reader, plan))
    assert outcome.result is None and outcome.error.code is RefusalCode.ACQ_POISON
    assert len(ring.cd_reads) == 2


def test_finish_session_requires_a_confirmed_disconnect():
    ring = FakeRing({}, disconnect_confirms=False)
    with pytest.raises(Refusal) as refused:
        asyncio.run(acquire.finish_session(ring))
    assert refused.value.code is RefusalCode.ACQ_POISON


# -- battery and passive observation -----------------------------------------------------------
def test_battery_reader_sends_exactly_one_query():
    ring = FakeRing({}, battery=(77, False))

    async def run():
        reader = acquire.BatteryReader(ring, None, timeout=0.2, spacing=0.0)
        await ring.start_notify(protocol.UART_TX_CHAR_UUID, reader.notify)
        result = await reader.read()
        with pytest.raises(Refusal):
            await reader.read()
        return result

    assert asyncio.run(run()) == (77, False)
    assert ring.writes == [(fr.UART_RX, bytes(protocol.BATTERY_PACKET))] and ring.cd_reads == []


@pytest.mark.parametrize("faults", [
    FaultPlan(on_subscribe=(fr.status_packet(0x0C),)),
])
def test_battery_reader_refuses_unexpected_traffic(faults):
    ring = FakeRing({}, faults=faults)

    async def run():
        reader = acquire.BatteryReader(ring, None, timeout=0.2, spacing=0.0)
        await ring.start_notify(protocol.UART_TX_CHAR_UUID, reader.notify)
        await asyncio.sleep(0)
        return await reader.read()

    with pytest.raises(Refusal):
        asyncio.run(run())


def test_passive_observer_sends_nothing_and_stops_on_stream_traffic():
    quiet = FakeRing({}, faults=FaultPlan(on_subscribe=(fr.status_packet(0x0C), fr.status_packet(0x12))))

    async def run(ring):
        observer = acquire.PassiveObserver(None)
        await ring.start_notify(protocol.UART_TX_CHAR_UUID, observer.notify)
        return await observer.wait(0.05)

    summary = asyncio.run(run(quiet))
    assert summary["notifications"] == 2 and summary["families"] == {"73/0c": 1, "73/12": 1}
    assert summary["uart_commands_sent"] == 0 and summary["idle_proven"] is False
    assert quiet.writes == []
    noisy = FakeRing({}, faults=FaultPlan(on_subscribe=(bytes(protocol.make_packet(0xA1, b"\x03")),)))
    with pytest.raises(Refusal):
        asyncio.run(run(noisy))
    assert noisy.writes == []


# -- transcript ----------------------------------------------------------------------------
def test_transcript_chain_detects_tampering():
    ring, outcome = _session()
    lines = [json.dumps(row, sort_keys=True, separators=(",", ":")) for row in outcome.rows]
    heads = acquire.verify_transcript(lines)
    assert heads[-1] == outcome.reader.transcript_sha256
    tampered = json.loads(lines[5])
    tampered["packet"] = "00" * 16
    with pytest.raises(ValueError):
        acquire.verify_transcript(lines[:5] + [json.dumps(tampered)] + lines[6:])
    with pytest.raises(ValueError):
        acquire.verify_transcript(lines[:5] + lines[6:])
