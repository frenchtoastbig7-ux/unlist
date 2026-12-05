// Copyright (c) 2026 Sovereign Edge Inc. MIT licence.
package com.sovereignedge.unlist.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class LogicTest {
    private val host = "my-mac.example-tailnet.ts.net"

    // addresses -------------------------------------------------------------------------------

    @Test fun aBareHostBecomesHttps() {
        assertEquals("https://$host", normaliseAddress(host))
        assertEquals("https://$host", normaliseAddress("  My-Mac.Example-Tailnet.ts.net.  "))
    }

    @Test fun aPastedLinkIsCutDownToItsOrigin() {
        assertEquals("https://$host", normaliseAddress("https://$host/"))
        assertEquals("https://$host", normaliseAddress("HTTPS://$host/findings?status=candidate#top"))
        assertEquals("https://$host", normaliseAddress("https://$host:443/pair"))
        assertEquals("https://$host:8443", normaliseAddress("$host:8443/"))
    }

    @Test fun plainHttpIsUpgradedExceptForTheDebugHost() {
        assertEquals("https://$host", normaliseAddress("http://$host"))
        assertEquals("https://10.0.2.2:18798", normaliseAddress("http://10.0.2.2:18798"))
        assertEquals("http://10.0.2.2:18798", normaliseAddress("http://10.0.2.2:18798/", DEBUG_CLEARTEXT_HOSTS))
        assertEquals("http://10.0.2.2:18798", normaliseAddress("10.0.2.2:18798", DEBUG_CLEARTEXT_HOSTS))
        assertEquals("http://10.0.2.2", normaliseAddress("http://10.0.2.2:80", DEBUG_CLEARTEXT_HOSTS))
        assertEquals("https://10.0.2.2", normaliseAddress("https://10.0.2.2", DEBUG_CLEARTEXT_HOSTS))
        assertEquals("https://$host", normaliseAddress("http://$host", DEBUG_CLEARTEXT_HOSTS))
    }

    @Test fun whatIsNotAnAddressIsRefused() {
        for (bad in listOf("", "   ", "https://", "ftp://$host", "user:pw@$host", "https://user@$host/", "$host:0", "$host:99999",
            "$host:abc", "my mac!.ts.net", "-bad.ts.net", "a..b", "javascript:alert(1)", "[::1]:8788")) {
            assertNull(bad, normaliseAddress(bad))
        }
    }

    @Test fun onlyThePairedOriginCountsAsTheDashboard() {
        val origin = "https://$host"
        assertTrue(sameOrigin(origin, "https://$host/findings?status=candidate"))
        assertTrue(sameOrigin(origin, "https://$host"))
        assertTrue(sameOrigin(origin, "HTTPS://MY-MAC.example-tailnet.ts.net:443/x"))
        assertFalse(sameOrigin(origin, "http://$host/"))
        assertFalse(sameOrigin(origin, "https://$host:8443/"))
        assertFalse(sameOrigin(origin, "https://$host.evil.example/"))
        assertFalse(sameOrigin(origin, "https://evil.example/$host"))
        assertFalse(sameOrigin(origin, "https://$host@evil.example/"))
        assertFalse(sameOrigin(origin, "https://$host\\@evil.example/"))
        assertFalse(sameOrigin(origin, "mailto:someone@$host"))
        assertFalse(sameOrigin(origin, "about:blank"))
        assertTrue(sameOrigin("http://10.0.2.2:18798", "http://10.0.2.2:18798/pair"))
        assertFalse(sameOrigin("http://10.0.2.2:18798", "http://10.0.2.2:18797/"))
    }

    @Test fun paths() {
        assertEquals("/pair", pathOf("https://$host/pair?next=1#x"))
        assertEquals("/", pathOf("https://$host"))
        assertEquals("/findings", pathOf("http://10.0.2.2:18798/findings?status=candidate"))
        assertEquals("unlist.example:8788", hostOf("https://unlist.example:8788"))
    }

    @Test fun aPathFromOutsideCannotChangeTheHost() {
        val origin = "https://$host"
        for (ok in listOf("/", "/findings?status=candidate", "/subjects/me", "/requests?state=drafted")) {
            assertEquals(ok, safePath(ok))
            assertTrue(sameOrigin(origin, origin + safePath(ok)))
        }
        for (bad in listOf(null, "", "findings", "@evil.example/", ".evil.example/", ":8443/", "//evil.example/", "/\\evil.example", "/a b", "/a\n")) {
            assertEquals("/", safePath(bad))
        }
    }

    // pairing codes ---------------------------------------------------------------------------

    @Test fun codesIgnoreCaseSpacesAndTheDash() {
        assertEquals("ABCDEFGH", normaliseCode("abcd-efgh"))
        assertEquals("ABCDEFGH", normaliseCode(" ab cd - ef gh "))
        assertEquals("ABCD2345", normaliseCode("ABCD–2345"))
    }

    @Test fun charactersTheComputerNeverUsesAreDropped() {
        assertEquals("", normaliseCode("0O1IL"))
        assertEquals("A2", normaliseCode("a0o1il2"))
    }

    @Test fun aCodeStopsAtEightCharacters() {
        assertEquals("ABCDEFGH", normaliseCode("ABCDEFGHJKMN"))
    }

    @Test fun codesShowAsTwoGroupsOfFour() {
        assertEquals("", formatCode(""))
        assertEquals("ABC", formatCode("ABC"))
        assertEquals("ABCD", formatCode("ABCD"))
        assertEquals("ABCD-E", formatCode("ABCDE"))
        assertEquals("ABCD-EFGH", formatCode("ABCDEFGH"))
        assertEquals("ABCD-EFGH", formatCode(normaliseCode(formatCode("ABCDEFGH"))))
    }

    // the summary -----------------------------------------------------------------------------

    private val sample = """
        {"app": "unlist", "version": "0.1.0", "generated_at": "2026-12-05T01:16:27Z", "device": "Sam's phone",
         "subjects": [{"id": "me", "label": "Sam Doe", "score": 30, "band": "moderate"}],
         "counts": {"listings_to_review": 0, "accounts_to_review": 0, "requests_to_approve": 1,
                    "requests_overdue": 0, "reappeared": 0, "removed": 0, "breaches": 27}}
    """.trimIndent()

    @Test fun theDocumentedSummaryParses() {
        val s = parseSummary(sample)
        assertEquals("0.1.0", s.version)
        assertEquals("Sam's phone", s.device)
        assertEquals("2026-12-05T01:16:27Z", s.generatedAt)
        assertEquals(listOf(Subject("me", "Sam Doe", 30, "moderate")), s.subjects)
        assertEquals(Counts(requestsToApprove = 1, breaches = 27), s.counts)
    }

    @Test fun missingPartsOfASummaryReadAsEmpty() {
        val s = parseSummary("""{"app":"unlist","subjects":[{"id":"kid","score":140},{"id":"x","label":"X","score":-3}]}""")
        assertEquals(Counts(), s.counts)
        assertEquals("kid", s.subjects[0].label)
        assertEquals(100, s.subjects[0].score)
        assertEquals(0, s.subjects[1].score)
        assertEquals("", s.device)
    }

    @Test fun anAnswerThatIsNotUnlistIsRefused() {
        assertThrows(NotUnlist::class.java) { parseSummary("<html>Tailscale</html>") }
        assertThrows(NotUnlist::class.java) { parseSummary("""{"app":"something else","counts":{}}""") }
        assertThrows(NotUnlist::class.java) { parseSummary("""{"error":"not paired"}""") }
    }

    @Test fun eachTileOpensItsDashboardPage() {
        assertEquals(
            listOf("/findings?status=candidate", "/exposures?status=candidate", "/requests?state=drafted", "/requests?state=overdue",
                "/findings?status=reappeared", "/findings?status=removed", "/"),
            Tile.entries.map { it.path },
        )
        val c = Counts(1, 2, 3, 4, 5, 6, 7)
        assertEquals(listOf(1, 2, 3, 4, 5, 6, 7), Tile.entries.map { it.value(c) })
    }

    // alerts ----------------------------------------------------------------------------------

    @Test fun theFourWatchedCounts() {
        assertEquals(listOf(1, 3, 4, 5), watched(Counts(1, 2, 3, 4, 5, 6, 7)))
    }

    @Test fun theFirstCheckOnlySetsTheBaseline() {
        assertTrue(rises(null, Counts(listingsToReview = 9, requestsOverdue = 2)).isEmpty())
        assertTrue(rises(listOf(1, 2), Counts(listingsToReview = 9)).isEmpty()) // a stored value from some other shape
    }

    @Test fun aWatchedCountThatWentUpIsARise() {
        val up = rises(listOf(1, 0, 0, 0), Counts(listingsToReview = 3))
        assertEquals(listOf(Rise(Tile.Listings, 2, 3)), up)
        val two = rises(listOf(1, 1, 0, 0), Counts(listingsToReview = 1, requestsToApprove = 2, reappeared = 1))
        assertEquals(listOf(Tile.Approve, Tile.Reappeared), two.map { it.tile })
    }

    @Test fun sameLowerOrUnwatchedIsNotARise() {
        assertTrue(rises(listOf(2, 1, 1, 1), Counts(listingsToReview = 2, requestsToApprove = 1, requestsOverdue = 1, reappeared = 1)).isEmpty())
        assertTrue(rises(listOf(2, 1, 1, 1), Counts(listingsToReview = 1)).isEmpty())
        assertTrue(rises(listOf(0, 0, 0, 0), Counts(accountsToReview = 5, removed = 5, breaches = 5)).isEmpty())
    }

    @Test fun aCountThatFellAndRoseAgainAlerts() {
        var last: List<Int>? = watched(Counts(listingsToReview = 3))
        val seq = listOf(1, 2, 2, 5).map { Counts(listingsToReview = it) }
        val fired = seq.map { now -> rises(last, now).isNotEmpty().also { last = watched(now) } }
        assertEquals(listOf(false, true, false, true), fired)
    }

    @Test fun alertWordingCarriesCountsOnly() {
        assertEquals("1 listing to review" to listOf("1 listing to review"), alertText(listOf(Rise(Tile.Listings, 1, 1))))
        val (title, lines) = alertText(listOf(Rise(Tile.Listings, 1, 2), Rise(Tile.Approve, 1, 1), Rise(Tile.Overdue, 2, 2), Rise(Tile.Reappeared, 1, 1)))
        assertEquals("New in unlist", title)
        assertEquals(listOf("2 listings to review", "1 request to approve", "2 overdue requests", "1 listing has reappeared"), lines)
    }

    @Test fun bandsMapToThreeLevels() {
        assertEquals(listOf(0, 1, 2, 2), listOf("low", "moderate", "high", "severe").map { bandLevel(it, 0) })
        assertEquals(listOf(0, 1, 2), listOf(5, 20, 80).map { bandLevel("", it) })
    }
}
