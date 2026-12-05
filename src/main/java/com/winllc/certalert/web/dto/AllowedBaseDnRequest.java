package com.winllc.certalert.web.dto;

/**
 * Adding a base DN to the list notifications are sent about.
 *
 * <p>Checked by the service rather than an annotation, for the reason the lead days are: a
 * DN that does not parse is answered with what was wrong with it, not "request validation
 * failed".
 */
public record AllowedBaseDnRequest(String dn) {}
