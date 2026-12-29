---- MODULE SpineTwoLogDoneGate ----
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Agents, Blobs, MaxEpoch, MaxLedgerSeq

VARIABLES
    system_status,      \* "measurable" | "hot_dirty_or_missing" | "unmeasurable"
    authorised,         \* monitor the epoch and holder at the instant of publication
    epoch,              \* 0..MaxEpoch
    holder,             \* "none" \cup Agents
    task_state,         \* "Queued" | "Running" | "Verifying" | "Done"
    ledger_seq,         \* 0..MaxLedgerSeq
    cold_anchor,        \* 0..MaxLedgerSeq (anchored in Cold log)
    cold_flights,       \* SUBSET Blobs (blobs referenced by flight rows)
    cold_pruned,        \* SUBSET Blobs (blobs recorded in signed stream::PRUNING tombstones)
    cold_atoms,         \* SUBSET (1..MaxEpoch \X Blobs \X {"Pass", "Fail", "Unmeasurable"})
    cold_receipt,       \* SUBSET (1..MaxEpoch \X Blobs) (at most 1 sealed Receipt)
    hot_synced,         \* BOOLEAN (whether hot.sqlite matches cold truth)
    hot_flights,        \* SUBSET Blobs
    hot_other,          \* projected anchor, tombstones and sealed verdicts
    hot_receipt,        \* SUBSET (1..MaxEpoch \X Blobs)
    cas_blobs           \* SUBSET Blobs (physical files present in cas/blobs/)

vars == <<system_status, authorised, epoch, holder, task_state, ledger_seq, cold_anchor,
          cold_flights, cold_pruned, cold_atoms, cold_receipt,
          hot_synced, hot_flights, hot_other, hot_receipt, cas_blobs>>

ColdOther == <<cold_anchor, cold_pruned, cold_atoms>>

PinnedBlobs ==
    LET sealedBlobs == { b \in Blobs :
            (\E e \in 1..MaxEpoch, v \in {"Pass", "Fail", "Unmeasurable"} : <<e, b, v>> \in cold_atoms)
            \/ (\E e \in 1..MaxEpoch : <<e, b>> \in cold_receipt) }
        activeBlobs == IF task_state \in {"Running", "Verifying"} THEN cold_flights \ cold_pruned ELSE {}
    IN sealedBlobs \cup activeBlobs

Init ==
    /\ authorised = TRUE
    /\ system_status = "measurable"
    /\ epoch = 0
    /\ holder = "none"
    /\ task_state = "Queued"
    /\ ledger_seq = 1
    /\ cold_anchor = 1
    /\ cold_flights = {}
    /\ cold_pruned = {}
    /\ cold_atoms = {}
    /\ cold_receipt = {}
    /\ hot_synced = TRUE
    /\ hot_flights = {}
    /\ hot_receipt = {}
    /\ hot_other = <<1, {}, {}>>
    /\ cas_blobs = {}

\* Claim or Cross-Agent Handoff (advances Epoch, fences previous agent)
ClaimOrHandoff(a) ==
    /\ UNCHANGED authorised
    /\ system_status = "measurable"
    /\ task_state \in {"Queued", "Running"}
    /\ epoch < MaxEpoch
    /\ ledger_seq < MaxLedgerSeq
    /\ epoch' = epoch + 1
    /\ holder' = a
    /\ task_state' = "Running"
    /\ ledger_seq' = ledger_seq + 1
    /\ cold_anchor' = ledger_seq + 1
    /\ hot_synced' = TRUE
    /\ UNCHANGED <<system_status, cold_flights, cold_pruned, cold_atoms, cold_receipt,
                   hot_flights, hot_receipt, cas_blobs>>
    /\ hot_other' = ColdOther'

\* Stage CAS blob outside lock, publish & append Cold flight record, then sync Hot (or crash before Hot sync!)
RecordFlightColdOnly(a, e, b) ==
    /\ UNCHANGED hot_other
    /\ authorised' = (a = holder /\ e = epoch)
    /\ system_status = "measurable"
    /\ task_state = "Running"
    /\ holder = a
    /\ e = epoch               \* Epoch authority fence!
    /\ cas_blobs' = cas_blobs \cup {b}
    /\ cold_flights' = cold_flights \cup {b}
    /\ cold_pruned' = cold_pruned \ {b}   \* Re-publishing a previously pruned digest revives it!
    /\ hot_synced' = FALSE
    /\ system_status' = "hot_dirty_or_missing"
    /\ UNCHANGED <<epoch, holder, task_state, ledger_seq, cold_anchor,
                   cold_atoms, cold_receipt, hot_flights, hot_receipt>>

SyncOrRebuildHot ==
    /\ UNCHANGED authorised
    /\ system_status \in {"measurable", "hot_dirty_or_missing"}
    /\ IF ledger_seq < cold_anchor
       THEN /\ system_status' = "unmeasurable"
            /\ UNCHANGED <<hot_synced, hot_flights, hot_receipt, hot_other>>
       ELSE /\ system_status' = "measurable"
            /\ hot_synced' = TRUE
            /\ hot_flights' = cold_flights
            /\ hot_receipt' = cold_receipt
            /\ hot_other' = ColdOther
    /\ UNCHANGED <<epoch, holder, task_state, ledger_seq, cold_anchor,
                   cold_flights, cold_pruned, cold_atoms, cold_receipt, cas_blobs>>

\* Fault: hot.sqlite deleted or torn on crash
LoseHotIndex ==
    /\ UNCHANGED authorised
    /\ system_status \in {"measurable", "hot_dirty_or_missing"}
    /\ system_status' = "hot_dirty_or_missing"
    /\ hot_synced' = FALSE
    /\ hot_flights' = {}
    /\ hot_other' = <<0, {}, {}>>
    /\ hot_receipt' = {}
    /\ UNCHANGED <<epoch, holder, task_state, ledger_seq, cold_anchor,
                   cold_flights, cold_pruned, cold_atoms, cold_receipt, cas_blobs>>

\* Fault: external truncation/rollback of WAG ledger below Cold anchor -> detected fail-closed!
TamperRollbackLedger ==
    /\ UNCHANGED hot_other
    /\ UNCHANGED authorised
    /\ ledger_seq > 0
    /\ system_status = "measurable"
    /\ ledger_seq' = 0
    /\ system_status' = "hot_dirty_or_missing"
    /\ UNCHANGED <<epoch, holder, task_state, cold_anchor,
                   cold_flights, cold_pruned, cold_atoms, cold_receipt,
                   hot_synced, hot_flights, hot_receipt, cas_blobs>>

\* Submit & independent Court/Verifier judgment seals ExperienceAtom
SubmitAndJudge(a, e, b, v) ==
    /\ authorised' = (a = holder /\ e = epoch)
    /\ system_status = "measurable"
    /\ task_state \in {"Running", "Verifying"}
    /\ holder = a
    /\ e = epoch
    /\ b \in cas_blobs
    /\ b \in cold_flights \ cold_pruned
    /\ cold_atoms' = cold_atoms \cup {<<e, b, v>>}
    /\ task_state' = IF v = "Pass" THEN "Verifying" ELSE "Running"
    /\ hot_synced' = TRUE
    /\ hot_flights' = cold_flights
    /\ hot_receipt' = cold_receipt
    /\ UNCHANGED <<system_status, epoch, holder, ledger_seq, cold_anchor,
                   cold_flights, cold_pruned, cold_receipt, cas_blobs>>
    /\ hot_other' = ColdOther'

\* DoneGate: Commit Receipt ONLY if sealed ExperienceAtom(e, b, "Pass") exists for current epoch!
CommitDoneReceipt(e, b) ==
    /\ UNCHANGED hot_other
    /\ UNCHANGED authorised
    /\ system_status = "measurable"
    /\ task_state = "Verifying"
    /\ e = epoch
    /\ cold_receipt = {}
    /\ <<e, b, "Pass">> \in cold_atoms
    /\ b \in cas_blobs
    /\ cold_receipt' = {<<e, b>>}
    /\ system_status' = "hot_dirty_or_missing"
    /\ hot_synced' = FALSE
    /\ UNCHANGED <<hot_receipt, hot_flights>>
    /\ task_state' = "Done"
    /\ UNCHANGED <<epoch, holder, ledger_seq, cold_anchor,
                   cold_flights, cold_pruned, cold_atoms, cas_blobs>>

\* Cancel/Finalize without Done so unsealed flight blobs become eligible for TTL GC
FinalizeFailedAttempt ==
    /\ UNCHANGED hot_other
    /\ UNCHANGED authorised
    /\ system_status = "measurable"
    /\ task_state = "Running"
    /\ task_state' = "Queued"
    /\ holder' = "none"
    /\ UNCHANGED <<system_status, epoch, ledger_seq, cold_anchor,
                   cold_flights, cold_pruned, cold_atoms, cold_receipt,
                   hot_synced, hot_flights, hot_receipt, cas_blobs>>

\* CAS Quota/TTL GC: MUST append signed stream::PRUNING tombstone BEFORE unlinking unpinned blob!
PruneExpiredUnpinnedBlob(b) ==
    /\ UNCHANGED authorised
    /\ system_status = "measurable"
    /\ b \in cold_flights \ cold_pruned
    /\ b \notin PinnedBlobs
    /\ cold_pruned' = cold_pruned \cup {b}
    /\ UNCHANGED cas_blobs
    /\ UNCHANGED <<system_status, epoch, holder, task_state, ledger_seq, cold_anchor,
                   cold_flights, cold_atoms, cold_receipt,
                   hot_synced, hot_flights, hot_receipt>>
    /\ hot_other' = ColdOther'

\* Recheck after any crash, publication or new pin between pruning and unlink.
UnlinkTombstonedBlob(b) ==
    /\ UNCHANGED hot_other
    /\ system_status = "measurable"
    /\ b \in cas_blobs
    /\ b \in cold_pruned
    /\ cas_blobs' = cas_blobs \ {b}
    /\ UNCHANGED <<system_status, authorised, epoch, holder, task_state, ledger_seq,
                   cold_anchor, cold_flights, cold_pruned, cold_atoms, cold_receipt,
                   hot_synced, hot_flights, hot_receipt>>

\* A WAG debit may have reached stable storage before the Spine append.
LedgerAhead ==
    /\ system_status = "measurable"
    /\ ledger_seq < MaxLedgerSeq
    /\ ledger_seq' = ledger_seq + 1
    /\ system_status' = "hot_dirty_or_missing"
    /\ UNCHANGED <<authorised, epoch, holder, task_state, cold_anchor, cold_flights,
                   cold_pruned, cold_atoms, cold_receipt, hot_synced, hot_flights,
                   hot_receipt, hot_other, cas_blobs>>

Next ==
    \/ LedgerAhead
    \/ (system_status = "unmeasurable" /\ UNCHANGED vars)
    \/ \E b \in Blobs : UnlinkTombstonedBlob(b)
    \/ \E a \in Agents : ClaimOrHandoff(a)
    \/ \E a \in Agents, e \in 1..MaxEpoch, b \in Blobs : RecordFlightColdOnly(a, e, b)
    \/ SyncOrRebuildHot
    \/ LoseHotIndex
    \/ TamperRollbackLedger
    \/ \E a \in Agents, e \in 1..MaxEpoch, b \in Blobs, v \in {"Pass", "Fail", "Unmeasurable"} : SubmitAndJudge(a, e, b, v)
    \/ \E e \in 1..MaxEpoch, b \in Blobs : CommitDoneReceipt(e, b)
    \/ FinalizeFailedAttempt
    \/ \E b \in Blobs : PruneExpiredUnpinnedBlob(b)

\* ================= SAFETY INVARIANTS =================

\* I1: When measurable, Hot SQLite index equals Cold signed JSONL truth and Ledger >= Cold Anchor.
TwoLogEquivalenceWhenMeasurable ==
    (system_status = "measurable") =>
        (/\ hot_synced = TRUE
         /\ hot_flights = cold_flights
         /\ hot_receipt = cold_receipt
         /\ hot_other = ColdOther
         /\ ledger_seq >= cold_anchor)

\* I2: DoneGate Soundness — Done requires a unique Receipt backed by a sealed Pass ExperienceAtom!
DoneGateSoundness ==
    /\ Cardinality(cold_receipt) <= 1
    /\ (task_state = "Done") => (Cardinality(cold_receipt) = 1)
    /\ \A r \in cold_receipt :
        \E e \in 1..MaxEpoch, b \in Blobs :
            /\ r = <<e, b>>
            /\ e = epoch
            /\ <<e, b, "Pass">> \in cold_atoms

\* I3: CAS Referential Integrity — Every pinned blob exists on disk, and every missing flight blob has a signed pruning tombstone!
CasPinAndTombstoneIntegrity ==
    (system_status = "measurable") =>
        (/\ PinnedBlobs \subseteq cas_blobs
         /\ \A b \in cold_flights : (b \in cas_blobs) \/ (b \in cold_pruned))

\* I4: No future/invalid epoch ever appears in atoms or receipts.
EpochAuthoritySafety ==
    /\ authorised
    /\ \A a \in cold_atoms : \E e \in 1..MaxEpoch, b \in Blobs, v \in {"Pass", "Fail", "Unmeasurable"} :
        a = <<e, b, v>> /\ e <= epoch
====
