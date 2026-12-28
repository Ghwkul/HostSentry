-- Rename default platform branding from PatchGuard to HostSentry
UPDATE branding_settings
SET company_name = 'HostSentry',
    product_name = 'HostSentry Enterprise',
    updated_at   = NOW()
WHERE id = 'default'
  AND (company_name IN ('PatchGuard', 'PatchGuard Security', '') OR product_name IN ('PatchGuard', 'PatchGuard Enterprise', ''));

UPDATE smtp_settings
SET from_name  = 'HostSentry Alerts',
    updated_at = NOW()
WHERE id = 'default'
  AND from_name IN ('PatchGuard Alerts', '');
