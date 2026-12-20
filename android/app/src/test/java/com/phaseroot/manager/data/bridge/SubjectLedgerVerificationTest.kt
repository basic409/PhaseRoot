// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SubjectLedgerVerificationTest {

    @Test
    fun missingSubjectLedgerIsTreatedAsVerifiedCleanState() {
        assertTrue(isSubjectLedgerVerified(SubjectLedger.Missing))
    }

    @Test
    fun okSubjectLedgerIsTreatedAsVerified() {
        assertTrue(isSubjectLedgerVerified(SubjectLedger.Ok(emptySet(), 0)))
        assertTrue(isSubjectLedgerVerified(SubjectLedger.Ok(setOf(10310, 10311), 2)))
    }

    @Test
    fun corruptSubjectLedgerIsTreatedAsUnverified() {
        assertFalse(isSubjectLedgerVerified(SubjectLedger.Corrupt("stat failed: EACCES")))
        assertFalse(isSubjectLedgerVerified(SubjectLedger.Corrupt("bad field 'garbage'")))
    }

    @Test
    fun runtimeAllowMemberMapsToReplayStateWithoutMaskingDrift() {
        assertEquals("applied", mapRuntimeAllowReplayState(true, null))
        assertEquals("applied", mapRuntimeAllowReplayState(true, "unconfirmed"))
        assertEquals("unconfirmed", mapRuntimeAllowReplayState(false, "applied"))
        assertEquals("unconfirmed", mapRuntimeAllowReplayState(false, null))
        assertEquals("applied", mapRuntimeAllowReplayState(null, "applied"))
        assertNull(mapRuntimeAllowReplayState(null, null))
    }
}
