package com.sentinelops.service.logic;

import com.sentinelops.entity.Finding;
import com.sentinelops.entity.Severity;
import com.sentinelops.repository.FindingRepository;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class UsernameHarvesterTest {

    private static Finding findingWithDescription(String description) {
        Finding f = new Finding("f1", "e1", "r1", null, "Some finding", Severity.MEDIUM);
        f.setDescription(description);
        return f;
    }

    @Test
    void emailsInPriorFindingsAreHarvestedAndDeduped() {
        FindingRepository findings = mock(FindingRepository.class);
        when(findings.findByTargetId("t1")).thenReturn(List.of(
                findingWithDescription("Leaked email admin@customer.example in the response"),
                findingWithDescription("Same address admin@customer.example appeared again, plus jane.doe@customer.example")));

        var harvester = new UsernameHarvester(findings);
        List<String> harvested = harvester.harvest("t1");

        assertEquals(2, harvested.size());
        assertTrue(harvested.contains("admin@customer.example"));
        assertTrue(harvested.contains("jane.doe@customer.example"));
    }

    @Test
    void candidateUsernamesCombinesCommonListAndHarvested() {
        FindingRepository findings = mock(FindingRepository.class);
        when(findings.findByTargetId("t1")).thenReturn(List.of(findingWithDescription("contact ceo@customer.example")));

        var harvester = new UsernameHarvester(findings);
        List<String> candidates = harvester.candidateUsernames("t1");

        assertTrue(candidates.contains("admin"));
        assertTrue(candidates.contains("ceo@customer.example"));
    }

    @Test
    void noFindingsMeansOnlyTheCommonList() {
        FindingRepository findings = mock(FindingRepository.class);
        when(findings.findByTargetId("t1")).thenReturn(List.of());

        var harvester = new UsernameHarvester(findings);

        assertTrue(harvester.harvest("t1").isEmpty());
        assertEquals(UsernameHarvester.COMMON_USERNAMES.size(), harvester.candidateUsernames("t1").size());
    }
}
