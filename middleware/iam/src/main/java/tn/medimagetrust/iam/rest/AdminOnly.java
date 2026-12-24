package tn.medimagetrust.iam.rest;

import jakarta.ws.rs.NameBinding;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Ressource réservée à l'administrateur : {@link AdminOnlyFilter} répond 404 à tout autre rôle, avec un événement d'audit. À
 * porter en plus de {@code @RolesAllowed}, qui reste la seconde barrière.
 */
@NameBinding
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD})
@interface AdminOnly {
}
