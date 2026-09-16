# SiteScope Project Guide

## Purpose

SiteScope is a website, domain, and security intelligence tool. It presents publicly observable website configuration details to help users understand a site's health, DNS, SSL/TLS, domain, email-security, and related security posture.

Anonymous scanning remains free.

## Current Features

- Website and domain intelligence scanning for publicly observable information.
- Health, DNS, SSL/TLS, domain, email-security, and security assessment information in the product UI.
- Separate **Overview** and **Security Assessment** views.
- A Monitoring UI is present, but real monitoring has not been implemented yet.

## Current Architecture

The project is organized as a single repository with a Vite/React frontend and a Node.js/Express backend. The root scripts start and stop the local services. Keep the existing frontend and backend as the application source of truth; do not create a parallel frontend.

## Git State

The current primary branch is main.

## Product and UI Rules

- Keep the UI compact, professional, and neutral: no emoji and no excessive scrolling.
- Do not fabricate data.
- Treat unavailable checks as unavailable, not as failures.
- Preserve working functionality when making changes.

## Planned Work

The next planned work is Google/Supabase authentication.

Future work also includes:

- Google login with Supabase.
- DNS exact-hostname and CNAME lookup.
- Reverse DNS lookup.
- Real monitoring implementation behind the existing Monitoring UI.

## Development Rules

- Inspect existing code before making changes.
- Test actual browser behavior.
- Make small, focused changes.
- Commit or push only when explicitly requested.
