"""Shared types for the unified firmware adapter (docs/UNIFIED_ADAPTER.md section 5).

Pure data. No I/O. Never imports bleak, capstone or unicorn.

This is the day-0 contract module shared by engineers A (adapter core), B
(acquisition and partition reconstruction) and C (onboarding and emulation).
Names, fields and types follow section 5 of the design exactly; changing any of
them needs the agreement of all three owners. Nothing in this module can build,
write or flash an image, and nothing here is physical validation.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Literal, Mapping, NewType

FileOffset = NewType("FileOffset", int)   # offset into the OTA container file
AbsAddr = NewType("AbsAddr", int)         # runtime address (flash or RAM)

OTA_MAGIC = bytes.fromhex("e5c3bd81")
FOREIGN_MAGIC = bytes.fromhex("78563412")       # R02_V3.0 lineage: detect and refuse
WRAPPER_SIZE = 0x50
NESTED_HEADER_SIZE = 0x400
PAYLOAD_START = 0x450
APP_PARTITION_ADDRESS = 0x826000
APP_PAYLOAD_ADDRESS = 0x826400
APP_PARTITION_SIZE = 0x24000                    # measured on R02_CC07 only
MAX_PAYLOAD_LENGTH = APP_PARTITION_SIZE - NESTED_HEADER_SIZE
HEADER_UUID = bytes.fromhex("f94c6b7e11c5eb118282f74a0c0cef5b")
NOT_READY_BIT = 0x0080
CD01_MAX_READ = 14
RAM_WINDOW = (0x200000, 0x210000)
REVOKED_SHA256 = frozenset({
    "b1070bed755ce14936501431e379c6c47570ce747265fe0b6af0e87553eb2dc4",  # RT02CR unified V1
    "ea5b7a61041d7c64213307018a29f7dc6d803a135afd94d1f1a25178c0ab5026",  # RT12COL V3
    "21de9507955e102e846932f1d3c1b16e736a73d9d355560af8cf89cc61093d78",  # RT12COL V4-LP2
    "23267b5e25e65591349861048c24b72b5cdbc60ea2d583a58315b4cd33d38217",  # RT12COL V5-LP1
})

Family = Literal["rt02cr", "rt12col"]
Layout = Literal["A", "B"]
ServiceKind = Literal["UART", "DFU", "DIS", "FEE7", "HID"]
Tier = Literal["REPRODUCTION_ONLY", "ANALYSIS_ONLY", "OFFLINE_PROVEN"]
Placement = Literal["x48-branch", "fee7-db"]

# Exact SiteMap.symbols keys. Code symbols are FileOffset; *_ram symbols are AbsAddr.
CODE_SYMBOLS = (
    "entry", "service_setup", "crc16_table", "dfu_timer_fn", "dfu_timer_imm",
    "rx_prelude", "cd_handler", "legacy_gate", "a1_handler", "a1_dispatch_call",
    "arm04", "arm05", "raw_start", "raw_timer_imm", "raw_timer_decoy", "raw_stop_call",
    "producer", "timer_create", "timer_stop_delete", "owner_release", "owner_request",
    "sensor_enable", "sensor_enable_resume", "indicator_cancel", "optical_arm",
    "optical_return_tail", "chip_control", "chip_write", "idle_site", "accel_wake",
    "chip_selector", "stk_branch", "lis_branch", "x48_start", "x48_end",
    "x48_redirect_island", "disc_hook", "disc_cleanup", "conn_param_call",
    "maintenance_fn", "maintenance_literal", "lease_body", "lease_epilogue",
    "notify_enqueue", "hid_notify", "reset_pool", "overlay_descriptor",
)
RAM_SYMBOLS = ("state_base_ram", "mode_byte_ram", "active_byte_ram", "timer_slot_ram",
               "link_state_ram", "accel_driver_base_ram")


class RefusalCode(str, Enum):
    # identification (A)
    DENY_REVOKED = "R-DENY-REVOKED"; CONTAINER_FOREIGN = "R-CONTAINER-FOREIGN"
    CONTAINER = "R-CONTAINER"; HEADER_STATE = "R-HEADER-STATE"; ENTRY_VECTOR = "R-ENTRY-VECTOR"
    TAIL_CHAIN = "R-TAIL-CHAIN"; FAMILY_UNKNOWN = "R-FAMILY-UNKNOWN"; VERSION_RECORD = "R-VERSION-RECORD"
    # locator (A)
    SIG_MISSING = "R-SIG-MISSING"; SIG_AMBIGUOUS = "R-SIG-AMBIGUOUS"; SIG_LOW_MARGIN = "R-SIG-LOW-MARGIN"
    ROUTE_DISAGREE = "R-ROUTE-DISAGREE"; FORM_UNKNOWN = "R-FORM-UNKNOWN"; FORM_MIXED = "R-FORM-MIXED"
    BAD_OPERAND = "R-BAD-OPERAND"; TARGET_SIG = "R-TARGET-SIG"; CONSTRAINT = "R-CONSTRAINT"
    ALREADY_PATCHED = "R-ALREADY-PATCHED"; LOCATE_REGRESSION = "R-LOCATE-REGRESSION"
    PROTECT_UNLOCATED = "R-PROTECT-UNLOCATED"
    # recipe / plan (A)
    RECIPE_NONE = "R-RECIPE-NONE"; ATTESTATION_MISSING = "R-ATTESTATION-MISSING"
    ATTESTATION_MISMATCH = "R-ATTESTATION-MISMATCH"; TEMPLATE_LAYOUT = "R-TEMPLATE-LAYOUT"
    HELPER_CAPACITY = "R-HELPER-CAPACITY"; HOST_NOT_RETIRED = "R-HOST-NOT-RETIRED"
    RELOC_RANGE = "R-RELOC-RANGE"; RELOC_UNBOUND = "R-RELOC-UNBOUND"; STAMP_UNDECIDED = "R-STAMP-UNDECIDED"
    EDIT_PROTECTED = "R-EDIT-PROTECTED"; EDIT_OVERLAP = "R-EDIT-OVERLAP"; EDIT_BOUNDARY = "R-EDIT-BOUNDARY"
    EDIT_OLD_MISMATCH = "R-EDIT-OLD-MISMATCH"; SIZE_CHANGE = "R-SIZE-CHANGE"
    # proofs (A runs; C supplies emulated ones)
    PROOF_FAILED = "R-PROOF-FAILED"; PROOF_MISSING = "R-PROOF-MISSING"; PROOF_WEAK = "R-PROOF-WEAK"
    EMU_FAULT = "R-EMU-FAULT"; NONDETERMINISTIC = "R-NONDETERMINISTIC"; DIGEST_DRIFT = "R-DIGEST-DRIFT"
    # output (A)
    IMAGE_UNREGISTERED = "R-IMAGE-UNREGISTERED"; OUT_EXISTS = "R-OUT-EXISTS"
    OUT_FORBIDDEN_PATH = "R-OUT-FORBIDDEN-PATH"; OUTPUT_DENIED = "R-OUTPUT-DENIED"
    # acquisition (B)
    ACQ_IDENTITY = "R-ACQ-IDENTITY"; ACQ_TEMPLATE = "R-ACQ-TEMPLATE"; ACQ_POISON = "R-ACQ-POISON"
    ACQ_BUDGET = "R-ACQ-BUDGET"; ACQ_UNAUTH = "R-ACQ-UNAUTH"; ACQ_DISAGREE = "R-ACQ-DISAGREE"
    ACQ_PLAN = "R-ACQ-PLAN"
    # onboarding / attestation (C)
    NOVEL_CODE = "R-NOVEL-CODE"; ATTEST_CHIP = "R-ATTEST-CHIP"; ONBOARD_STATE = "R-ONBOARD-STATE"


class Refusal(Exception):
    """Loud, typed refusal. `not_done` states what was NOT done (always non-empty)."""
    def __init__(self, code: RefusalCode, stage: str, detail: Mapping | None = None,
                 not_done: str = "nothing was built, written or sent"):
        super().__init__(f"{code.value} at {stage}: {dict(detail or {})}")
        self.code, self.stage, self.detail, self.not_done = code, stage, dict(detail or {}), not_done


def canonical_sha256(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class RingIdentity:
    address: str            # exact platform address / CoreBluetooth UUID
    name: str               # e.g. "COLMI R02_D507"
    dis_hardware: str       # DIS 2A27, e.g. "RT02CR_V3.1"
    dis_firmware: str       # DIS 2A26, e.g. "RT02CR_3.12.92_260428"


@dataclass(frozen=True)
class Identity:
    family: Family
    hardware: str
    wrapper_firmware: str
    embedded_release: str            # e.g. "3.12.92_"
    embedded_date: str               # e.g. "260428"
    dis_firmware: str                # family prefix + release + date
    size: int
    file_sha256: str
    payload_sha256: str
    flags: int
    header_sha_valid: bool
    bias: int                        # derived from the entry vector
    ledger_status: Literal["known-base", "known-derived", "unknown-version"]
    ledger_row: str | None


@dataclass(frozen=True)
class Site:
    role: str
    offset: int                      # FileOffset
    length: int
    form: str                        # "vendor" | "upstream" | "layout-A" | "layout-B" | ...
    routes: tuple[tuple[str, int], ...]   # (route name, offset); all offsets equal
    hits: int
    margin: int | None
    evidence_sha256: str


@dataclass(frozen=True)
class ServiceReg:
    kind: ServiceKind
    call_site: int                   # FileOffset of the BL inside service_setup
    add_fn: int
    database: int
    size: int
    callback_table: int | None


@dataclass(frozen=True)
class SiteMap:
    bias: int
    layout: Layout
    sites: Mapping[str, Site]
    symbols: Mapping[str, int]       # keys from CODE_SYMBOLS / RAM_SYMBOLS (active_byte_ram absent on layout A)
    notify_calls: tuple[tuple[int, int | None, str], ...]   # (site, subtype or None, "bl"|"nop")
    queue_retry_limits: tuple[int, int, int, int]
    version_records: tuple[tuple[int, int], ...]            # 3 x (release offset, date offset)
    services: tuple[ServiceReg, ...]                        # in call order as found
    dfu_closure: tuple[int, ...]                            # function entries
    protected: tuple[tuple[int, int, str], ...]             # [start, end), reason
    carve_outs: tuple[tuple[int, int, str], ...]            # typed exceptions inside protected ranges
    coincidences: tuple[tuple[int, str], ...]               # adjudicated pointer-scan hits
    digest: str                                             # canonical_sha256 of everything above


@dataclass(frozen=True)
class PartitionDump:                 # B -> C
    ring: RingIdentity
    partition: bytes                 # 0x400 header + exactly header-declared payload
    payload_length: int
    flags: int
    stored_header_sha256: str
    payload_sha256: str
    header_sha_valid: bool
    headers_equal: bool              # header read three times, all equal
    requests: int
    batch_size: int
    quarantined: int
    transcript_sha256: str


@dataclass(frozen=True)
class AuthenticatedPartition:        # B -> C
    dump: PartitionDump
    auth: Literal["header-sha256", "dual-read"]
    second_transcript_sha256: str | None


@dataclass(frozen=True)
class RollbackContainer:             # B -> C -> A (manifest)
    variant: Literal["as-installed", "normalised"]
    data: bytes
    sha256: str
    payload_sha256: str
    firmware_string: str
    hardware_string: str
    install_approved: bool = False   # always False; a device tool records approval elsewhere


@dataclass(frozen=True)
class ReadPlan:                      # C (attestation) or A (fingerprint) -> B executes
    purpose: Literal["chip-id-attestation", "post-flash-fingerprint", "base-fingerprint"]
    ring: RingIdentity
    reads: tuple[tuple[int, int], ...]          # (abs address, length 1..14), in order
    repeats: Literal[1, 2]
    expect_target: tuple[str | None, ...]       # hex per read, None = not predicted
    expect_base: tuple[str | None, ...]
    schema: str = "whip.fwadapter.readplan.v1"
    # Chip-ID attestation on a ring running a ledgered DERIVED build of the
    # planned base: (derived ledger row id, its file SHA-256, payload SHA-256).
    # None = the ring runs the base itself. Hashed only when set, so existing
    # plan hashes are unchanged.
    installed_build: tuple[str, str, str] | None = None

    def max_requests(self) -> int:
        return len(self.reads) * self.repeats

    def sha256(self) -> str:
        doc = {"schema": self.schema, "purpose": self.purpose,
               "ring": vars(self.ring), "reads": self.reads,
               "repeats": self.repeats, "expect_target": self.expect_target,
               "expect_base": self.expect_base}
        if self.installed_build is not None:
            doc["installed_build"] = self.installed_build
        return canonical_sha256(doc)


@dataclass(frozen=True)
class ReadResult:                    # B -> C / A
    plan_sha256: str
    replies: tuple[bytes, ...]       # len == plan.max_requests(), in plan order
    transcript_sha256: str
    disconnect_confirmed: bool


@dataclass(frozen=True)
class SensorAttestation:             # C -> A
    ring: RingIdentity
    base_payload_sha256: str
    chip_id_addr: int                # AbsAddr in RAM_WINDOW
    chip_id: int                     # 0x23 (STK8321) or 0x44 (LIS2DW12); anything else refuses
    reads_equal: bool
    plan_sha256: str
    transcript_sha256: str
    installed_build: tuple[str, str, str] | None = None   # the plan's; None = taken on the base itself


@dataclass(frozen=True)
class Slot:
    offset: int
    kind: Literal["lit_ram", "lit_thumb", "bl", "b11"]
    symbol: str                      # a CODE_SYMBOLS / RAM_SYMBOLS key
    addend: int = 0


@dataclass(frozen=True)
class HelperTemplate:                # A defines and loads; C supplies stk_gesture_b.json
    name: str
    requires: frozenset[str]         # e.g. {"layout:B", "chip:0x23"}
    code: bytes                      # slots zero-filled (lit) or 00bf00bf (bl markers)
    slots: tuple[Slot, ...]
    exports: Mapping[str, int]       # helper entry name -> offset in code
    align: int                       # 4 for literal-pool templates
    source: str                      # repo path of the .S
    source_sha256: str
    reference_symbols: Mapping[str, int]
    reference_sha256: str            # sha256(instantiate(reference_symbols))


@dataclass(frozen=True)
class ProofResult:
    id: str                          # "P-…" static (A) or "E-…" emulated (C)
    passed: bool
    detail: Mapping
    limits: str                      # what the proof does NOT show


@dataclass(frozen=True)
class EmuContext:                    # A -> C
    recipe: str
    layout: Layout
    base: bytes
    output: bytes
    base_sitemap: SiteMap
    helper_exports: Mapping[str, int]           # helper entry -> FileOffset in output
    expected_services_out: tuple[ServiceKind, ...]
    fingerprint: ReadPlan | None
    # Phase 2 (appended with defaults; positional construction is unchanged):
    # the proof ids to run (() = REQUIRED_EMU_PROOFS[recipe]) and the selected
    # sensor driver's own located symbols (never part of base_sitemap).
    required: tuple[str, ...] = ()
    driver_symbols: Mapping[str, int] = field(default_factory=dict)
    # E-ADV: advertising set-parameter buffer changes the plan declares
    # ({"param": r1, "old": hex, "new": hex}); () = the output must advertise
    # byte-identically to the base. No recipe declares one today.
    adv_changes: tuple[Mapping, ...] = ()


EmuRunner = Callable[[EmuContext], "tuple[ProofResult, ...]"]

REQUIRED_EMU_PROOFS: Mapping[str, tuple[str, ...]] = {
    "rate25": ("E-STARTUP", "E-ADV", "E-A1", "E-CD"),
    "stk_core": ("E-STARTUP", "E-ADV", "E-A1", "E-HOOK-EQUIV", "E-GESTURE", "E-DISCONNECT", "E-CD"),
    "lis2dw12_core": ("E-STARTUP", "E-ADV", "E-A1", "E-LIS", "E-CD"),
    "hid_v8": ("E-STARTUP", "E-HID", "E-CD"),
}


@dataclass(frozen=True)
class AlignmentReport:               # C
    reference_sha256s: tuple[str, ...]
    coverage: Mapping[str, float]                         # reference sha -> aligned token fraction
    site_mapping: Mapping[str, Mapping[str, int | None]]  # role -> reference sha -> mapped offset
    unmatched_roles: tuple[str, ...]
    floor: float
    passed: bool


@dataclass(frozen=True)
class OnboardingRecord:              # C
    state: Literal["ACQUIRED", "AUTHENTICATED", "ROLLBACK_BUILT", "LOCATED",
                   "COMPARED", "PROPOSED", "ATTESTED"]
    ring: RingIdentity
    identity: Identity | None
    auth: str | None
    rollback_sha256: Mapping[str, str]            # variant -> sha256
    sitemap_digest: str | None
    alignment: AlignmentReport | None
    attestation: SensorAttestation | None
    proposed_ledger_row: Mapping | None           # never applied automatically
    refusals: tuple[Mapping, ...] = field(default_factory=tuple)
    # acquisition-safety-r3-02: the dumps came from a session the real BLE
    # connector did not register (fake ring, mock): not device evidence.
    simulated_session: bool = False
