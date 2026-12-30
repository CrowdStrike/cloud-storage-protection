#!/bin/bash
source /etc/profile
echo "Uploading test files, please wait..."
for f in /home/cloudshell-user/cloud-storage-protection/AWS/demo/testfiles/*
do
    [[ -f "$f" ]] || continue
    aws s3 cp "$f" "$BUCKET/$(basename "$f")"
done
echo "Upload complete. Check CloudWatch logs or use the get-findings command for scan results."