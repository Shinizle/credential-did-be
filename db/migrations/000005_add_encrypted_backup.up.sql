-- Add encrypted_backup column to store the identity backup encrypted by private key
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS encrypted_backup TEXT;
