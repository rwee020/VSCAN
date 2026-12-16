import asyncio
from datetime import datetime, timezone
from itertools import count

import pytest

from backend.app.services import pending_upload_service as service


_member_ids = count(10000)


class FakeMonotonic:
    def __init__(self):
        self.value = 100.0

    def __call__(self):
        return self.value


@pytest.fixture
def clock(monkeypatch):
    clock = FakeMonotonic()
    monkeypatch.setattr(service, "_monotonic", clock)
    yield clock
    clock.value += 301
    run(service.cleanup_expired_uploads())
    return clock


def run(awaitable):
    return asyncio.run(awaitable)


def new_member():
    return next(_member_ids)


def create(member_oid, message_id="message-1"):
    return service.create_pending_upload(
        member_oid=member_oid,
        message_id=message_id,
        file_name="software.json",
        file_size=128,
        received_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )


def claim(member_oid, message_id):
    return service.claim_pending_upload(member_oid, message_id)


def test_create_stores_initial_metadata_with_aware_received_at(clock):
    member_oid = new_member()

    upload = run(create(member_oid))

    assert upload == service.PendingUpload(
        message_id="message-1",
        file_name="software.json",
        file_size=128,
        received_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        expires_at=400.0,
        state=service.PendingUploadState.SELECTING_DEVICE,
    )
    assert upload.received_at.utcoffset().total_seconds() == 0
    assert run(service.get_pending_upload(member_oid)) == upload


def test_lifecycle_logs_include_record_details_and_processing_id(clock, caplog):
    member_oid = new_member()

    with caplog.at_level("INFO", logger=service.logger.name):
        run(create(member_oid))
        run(service.get_pending_upload(member_oid))
        upload_claim = run(claim(member_oid, "message-1"))
        run(
            service.release_pending_upload(
                member_oid,
                "message-1",
                upload_claim.processing_id,
            )
        )
        run(service.remove_pending_upload(member_oid, "message-1"))

    output = "\n".join(record.getMessage() for record in caplog.records)
    assert "Pending upload created" in output
    assert "Pending upload get |" in output
    assert "Pending upload claimed" in output
    assert "Pending upload released" in output
    assert "Pending upload removed" in output
    assert f"Member OID={member_oid}" in output
    assert "Message ID=message-1" in output
    assert "File Name='software.json'" in output
    assert "File Size=128" in output
    assert "Received At=2026-01-01T00:00:00+00:00" in output
    assert "Expires At=" in output
    assert "Remaining Seconds=" in output
    assert f"Processing ID={upload_claim.processing_id}" in output
    assert "Pending Count=0" in output


def test_members_have_independent_pending_uploads(clock):
    first_member, second_member = new_member(), new_member()

    first = run(create(first_member, "first"))
    second = run(create(second_member, "second"))

    assert first.message_id == "first"
    assert second.message_id == "second"


def test_upload_remains_available_before_five_minutes(clock):
    member_oid = new_member()
    run(create(member_oid))
    clock.value += 299.999

    assert run(service.get_pending_upload(member_oid)) is not None


def test_upload_ttl_can_preserve_remaining_time_from_original_event(clock):
    member_oid = new_member()

    upload = run(
        service.create_pending_upload(
            member_oid=member_oid,
            message_id="delayed-message",
            file_name="software.json",
            file_size=128,
            received_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            ttl_seconds=42.5,
        )
    )

    assert upload.expires_at == 142.5


def test_upload_expires_at_five_minutes(clock):
    member_oid = new_member()
    run(create(member_oid))
    clock.value += 300

    assert run(service.get_pending_upload(member_oid)) is None


def test_duplicate_message_id_does_not_reset_expiration(clock):
    member_oid = new_member()
    first = run(create(member_oid))
    clock.value += 120

    duplicate = run(
        service.create_pending_upload(
            member_oid=member_oid,
            message_id=first.message_id,
            file_name="renamed.json",
            file_size=999,
        )
    )

    assert duplicate == first
    assert duplicate.expires_at == 400.0
    assert duplicate.file_name == "software.json"


def test_second_file_does_not_overwrite_existing_upload(clock):
    member_oid = new_member()
    first = run(create(member_oid))

    with pytest.raises(service.PendingUploadAlreadyExistsError):
        run(create(member_oid, "message-2"))

    assert run(service.get_pending_upload(member_oid)) == first


def test_new_file_is_accepted_after_existing_upload_expires(clock):
    member_oid = new_member()
    run(create(member_oid, "old"))
    clock.value += 300

    new_upload = run(create(member_oid, "new"))

    assert new_upload.message_id == "new"
    assert new_upload.expires_at == 700.0


def test_claim_moves_selecting_upload_to_processing(clock):
    member_oid = new_member()
    run(create(member_oid))

    upload_claim = run(claim(member_oid, "message-1"))

    assert upload_claim.upload.state is service.PendingUploadState.PROCESSING


def test_parallel_claims_allow_only_one_winner(clock):
    member_oid = new_member()
    run(create(member_oid))

    async def claim_twice():
        return await asyncio.gather(
            claim(member_oid, "message-1"),
            claim(member_oid, "message-1"),
        )

    claims = run(claim_twice())

    assert sum(claim is not None for claim in claims) == 1
    assert run(service.get_pending_upload(member_oid)).state is service.PendingUploadState.PROCESSING
    winner = next(claim for claim in claims if claim is not None)
    assert run(
        service.remove_pending_upload(
            member_oid,
            "message-1",
            winner.processing_id,
        )
    )


def test_processing_upload_is_not_expired_by_get_or_cleanup(clock):
    member_oid = new_member()
    run(create(member_oid))
    upload_claim = run(claim(member_oid, "message-1"))
    clock.value += 301

    assert run(service.get_pending_upload(member_oid)).state is service.PendingUploadState.PROCESSING
    assert run(service.cleanup_expired_uploads()) == 0
    assert run(service.release_pending_upload(member_oid, "message-1", upload_claim.processing_id)) is None
    assert run(service.get_pending_upload(member_oid)) is None


def test_processing_upload_cannot_be_removed_without_its_claim(clock):
    member_oid = new_member()
    run(create(member_oid))
    upload_claim = run(claim(member_oid, "message-1"))

    assert run(service.remove_pending_upload(member_oid, "message-1")) is False
    assert run(service.remove_pending_upload(member_oid, "message-1", "old-claim")) is False
    assert run(service.get_pending_upload(member_oid)).state is service.PendingUploadState.PROCESSING
    assert run(service.remove_pending_upload(member_oid, "message-1", upload_claim.processing_id)) is True


def test_release_restores_selecting_state_without_extending_expiration(clock):
    member_oid = new_member()
    upload = run(create(member_oid))
    clock.value += 100
    upload_claim = run(claim(member_oid, upload.message_id))

    released = run(
        service.release_pending_upload(
            member_oid,
            upload.message_id,
            upload_claim.processing_id,
        )
    )

    assert released.state is service.PendingUploadState.SELECTING_DEVICE
    assert released.expires_at == upload.expires_at
    clock.value = upload.expires_at
    assert run(service.get_pending_upload(member_oid)) is None


def test_old_claim_cannot_release_or_remove_a_new_claim(clock):
    member_oid = new_member()
    run(create(member_oid))
    old_claim = run(claim(member_oid, "message-1"))
    run(service.release_pending_upload(member_oid, "message-1", old_claim.processing_id))
    new_claim = run(claim(member_oid, "message-1"))

    assert new_claim.processing_id != old_claim.processing_id
    assert (
        run(
            service.release_pending_upload(
                member_oid,
                "message-1",
                old_claim.processing_id,
            )
        )
        is None
    )
    assert (
        run(
            service.remove_pending_upload(
                member_oid,
                "message-1",
                old_claim.processing_id,
            )
        )
        is False
    )
    assert run(service.get_pending_upload(member_oid)).state is service.PendingUploadState.PROCESSING
    assert run(
        service.remove_pending_upload(
            member_oid,
            "message-1",
            new_claim.processing_id,
        )
    )


def test_processing_claim_cannot_remove_a_different_message(clock):
    first_member, second_member = new_member(), new_member()
    run(create(first_member, "first"))
    run(create(second_member, "second"))
    upload_claim = run(claim(first_member, "first"))

    assert (
        run(
            service.remove_pending_upload(
                second_member,
                "second",
                upload_claim.processing_id,
            )
        )
        is False
    )
    assert run(service.get_pending_upload(second_member)).message_id == "second"
    assert run(service.remove_pending_upload(first_member, "first", upload_claim.processing_id))


def test_completion_removes_claimed_upload(clock):
    member_oid = new_member()
    run(create(member_oid))
    upload_claim = run(claim(member_oid, "message-1"))

    assert run(
        service.remove_pending_upload(
            member_oid,
            "message-1",
            upload_claim.processing_id,
        )
    )
    assert run(service.get_pending_upload(member_oid)) is None


def test_cleanup_removes_all_expired_waiting_uploads(clock):
    first_member, second_member = new_member(), new_member()
    run(create(first_member, "first"))
    run(create(second_member, "second"))
    clock.value += 300

    assert run(service.cleanup_expired_uploads()) == 2
    assert run(service.get_pending_upload(first_member)) is None
    assert run(service.get_pending_upload(second_member)) is None


def test_expiration_logs_removal_reason_and_remaining_count(clock, caplog):
    member_oid = new_member()
    run(create(member_oid))
    expected_count_after_cleanup = len(service._pending_uploads) - 1
    clock.value += 300

    with caplog.at_level("INFO", logger=service.logger.name):
        assert run(service.cleanup_expired_uploads()) == 1

    output = "\n".join(record.getMessage() for record in caplog.records)
    assert "Pending upload expired" in output
    assert "Reason=cleanup_expired_uploads batch cleanup" in output
    assert f"Pending Count={expected_count_after_cleanup}" in output
    assert "Pending upload cleanup complete" in output
    assert "Reason=removed 1 record(s)" in output


def test_get_expiration_logs_expiration_removal_reason(clock, caplog):
    member_oid = new_member()
    run(create(member_oid))
    clock.value += 300

    with caplog.at_level("INFO", logger=service.logger.name):
        assert run(service.get_pending_upload(member_oid)) is None

    output = "\n".join(record.getMessage() for record in caplog.records)
    assert "Pending upload expired" in output
    assert "Reason=expired during operation" in output


def test_returned_upload_cannot_mutate_internal_record(clock):
    member_oid = new_member()
    upload = run(create(member_oid))

    with pytest.raises(AttributeError):
        upload.state = service.PendingUploadState.PROCESSING
    assert run(service.get_pending_upload(member_oid)).state is service.PendingUploadState.SELECTING_DEVICE
