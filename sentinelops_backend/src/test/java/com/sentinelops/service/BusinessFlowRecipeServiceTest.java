package com.sentinelops.service;

import com.sentinelops.config.AppProperties;
import com.sentinelops.entity.*;
import com.sentinelops.repository.BusinessFlowRecipeRepository;
import com.sentinelops.repository.TargetRepository;
import com.sentinelops.repository.TestIdentityRepository;
import com.sentinelops.service.logic.FlowStepValidator;
import com.sentinelops.service.logic.LoginFlowRunner;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class BusinessFlowRecipeServiceTest {

    private static final String STEPS = "[{\"action\":\"click\",\"selector\":\"text=Add to Cart\"},"
            + "{\"action\":\"click\",\"selector\":\"text=Checkout\"},"
            + "{\"action\":\"waitForURL\",\"pattern\":\"**/order-confirmation**\"}]";

    private TestIdentityService identityService(Target t) {
        var targets = mock(TargetRepository.class);
        when(targets.findById(t.getId())).thenReturn(Optional.of(t));
        AppProperties p = new AppProperties();
        p.getSecurity().setSecretKey(java.util.Base64.getEncoder().encodeToString(new byte[32]));
        return new TestIdentityService(mock(TestIdentityRepository.class), targets, mock(AccessService.class),
                mock(AuthorizationGateService.class), mock(LoginFlowRunner.class), mock(AuditService.class), p);
    }

    private BusinessFlowRecipeService service(Target t, BusinessFlowRecipeRepository repo) {
        return new BusinessFlowRecipeService(repo, identityService(t), new FlowStepValidator(), mock(AuditService.class));
    }

    @Test
    void acceptsAWellFormedRecipe() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var repo = mock(BusinessFlowRecipeRepository.class);
        var svc = service(t, repo);

        var view = svc.create("e1", "t1", "Checkout flow", STEPS, "order.id", "tess");
        assertEquals("Checkout flow", view.label());
        assertEquals(3, view.stepCount());
        assertEquals("order.id", view.orderIdPath());
        verify(repo).save(any());
    }

    @Test
    void defaultsTheOrderIdPathWhenBlank() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var svc = service(t, mock(BusinessFlowRecipeRepository.class));
        var view = svc.create("e1", "t1", "Checkout flow", STEPS, "  ", "tess");
        assertEquals("id", view.orderIdPath());
    }

    @Test
    void rejectsInvalidStepsJson() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var svc = service(t, mock(BusinessFlowRecipeRepository.class));
        assertThrows(IllegalArgumentException.class, () -> svc.create("e1", "t1", "L", "not json", null, "tess"));
        assertThrows(IllegalArgumentException.class, () -> svc.create("e1", "t1", "L", "[]", null, "tess"));
    }

    @Test
    void rejectsAnInvalidLabel() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var svc = service(t, mock(BusinessFlowRecipeRepository.class));
        assertThrows(IllegalArgumentException.class, () -> svc.create("e1", "t1", "", STEPS, null, "tess"));
        assertThrows(IllegalArgumentException.class, () -> svc.create("e1", "t1", "bad;label", STEPS, null, "tess"));
    }

    @Test
    void aRangeCannotHoldABusinessFlowRecipe() {
        Target t = new Target("t1", "e1", TargetKind.CIDR, "203.0.113.0/28", "tess");
        var svc = service(t, mock(BusinessFlowRecipeRepository.class));
        assertThrows(IllegalArgumentException.class, () -> svc.create("e1", "t1", "L", STEPS, null, "tess"));
    }

    @Test
    void rejectsAnInvalidOrderIdPath() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var svc = service(t, mock(BusinessFlowRecipeRepository.class));
        assertThrows(IllegalArgumentException.class, () -> svc.create("e1", "t1", "L", STEPS, "a;b", "tess"));
    }
}
