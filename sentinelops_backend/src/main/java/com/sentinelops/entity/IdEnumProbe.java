package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * Sequential/incremental id enumeration (ACC-07). One identity logs in; its own id is read straight out
 * of the login response at {@code idPath} (no manual resource id needed), then the engine tries nearby
 * ids with that SAME session to see whether another customer's data comes back.
 */
@Entity
@Table(name = "id_enum_probe")
public class IdEnumProbe {
    @Id
    @Column(length = 36)
    private String id;

    @Column(name = "target_id", nullable = false, length = 36)
    private String targetId;

    @Column(nullable = false, length = 64)
    private String label;

    /** Contains the literal placeholder "{id}" exactly once, e.g. "https://app.example.com/api/customers/{id}". */
    @Column(name = "url_template", nullable = false, length = 512)
    private String urlTemplate;

    @Column(name = "identity_id", nullable = false, length = 36)
    private String identityId;

    /** Dot-path into the identity's own login response body where ITS OWN numeric id appears, e.g. "data.customer.id". */
    @Column(name = "id_path", nullable = false, length = 255)
    private String idPath;

    /** How far above/below the identity's own id to try, e.g. 2 tries id-2, id-1, id+1, id+2. */
    @Column(name = "id_range", nullable = false)
    private int idRange = 2;

    @Column(name = "created_by", nullable = false)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected IdEnumProbe() {}

    public IdEnumProbe(String id, String targetId, String label, String urlTemplate, String identityId,
                       String idPath, int idRange, String createdBy) {
        this.id = id;
        this.targetId = targetId;
        this.label = label;
        this.urlTemplate = urlTemplate;
        this.identityId = identityId;
        this.idPath = idPath;
        this.idRange = idRange;
        this.createdBy = createdBy;
    }

    public String getId() { return id; }
    public String getTargetId() { return targetId; }
    public String getLabel() { return label; }
    public String getUrlTemplate() { return urlTemplate; }
    public String getIdentityId() { return identityId; }
    public String getIdPath() { return idPath; }
    public int getIdRange() { return idRange; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
}
