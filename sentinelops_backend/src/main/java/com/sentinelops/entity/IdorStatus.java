package com.sentinelops.entity;

/** Where a resource-based discovered endpoint stands in the IDOR workflow (see EndpointInventoryService). */
public enum IdorStatus { UNTESTED, PENDING, VERIFIED, FALSE_POSITIVE }
