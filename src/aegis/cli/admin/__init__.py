"""AEGIS Admin: the company-hosted server that enrolled employee machines report their AEGIS results to.

One deployment per company (self-hosted, e.g. Render + Neon). Admins sign in with the company's Clerk
instance (organization admins only); employee machines enroll with a one-time token issued by an admin and
then report with their own device key. Nothing is sent to the AEGIS developers (R11).
"""
