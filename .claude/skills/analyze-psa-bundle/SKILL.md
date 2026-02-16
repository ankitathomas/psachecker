---
name: analyze-psa-bundle
description: Analyze operator bundle images for Pod Security Admission (PSA) compliance
---

# Analyze PSA Bundle Image

Analyze a registry+v1 operator bundle image for Pod Security Admission (PSA) compliance.

## Steps

0. **Determine bundle image (if FBC catalog provided)**
   - Ask the user if the provided image is a File Based Catalog (FBC) image or a direct bundle image
   - If it's an FBC catalog:
     - First, use `docker pull <FBC image>` to pull the catalog image
     - Render the FBC contents: `opm render <FBC image> -o yaml > <temp catalog yaml file>`
     - Ask the user for the package or bundle name to search for
     - Determine the search criteria:
       - If user specified a package name (no version in name): search by package
         - `yq eval 'select(.schema == "olm.bundle") | select(.packageName == "<packageName>")' <catalog yaml>`
       - If user specified a bundle name (has version in name): search by bundle name
         - `yq eval 'select(.schema == "olm.bundle") | select(.name == "<bundle name>")' <catalog yaml>`
     - Extract the `.name`, `.packageName`, and `.image` fields from the result
     - Use the bundle image from the `.image` field for the remaining PSA evaluation steps
     - Note the package name and bundle name for the final output
   - If it's a direct bundle image, proceed directly to step 1

1. **Pull bundle image contents**
   - First, use `docker pull <image>` to pull the image to the local Docker image cache
   - If the docker pull fails (authentication issues, network errors, etc.), do not proceed and report the error
   - Then use `dcp -c /manifests -d <TEMP_DIR>` to pull manifests from the bundle image to a newly created, empty, local temporary directory
   - If the image is not a bundle image or does not contain a `/manifests` directory, do not proceed and report the issue

2. **Check overall PSA level**
   - Run `kubectl-psachecker inspect-workloads -R -f <path to manifests directory>`
   - The `-R` flag allows recursive scanning of the directory
   - This produces output in the format: `<namespace>: <psalevel>`
   - Record all namespace PSA levels

3. **Deep analysis for non-restricted levels**
   - If any `<psalevel>` is anything more permissive than `restricted`, run additional analysis
   - Execute `psa-csv-checker <clusterserviceversion file>` on the ClusterServiceVersion file in the temporary manifests directory
   - Only run this if a manifest with `kind: ClusterServiceVersion` exists
   - If no ClusterServiceVersion manifest exists, note this and skip

4. **Present results**
   - The **most restrictive allowed PSA level** is determined by the MORE RESTRICTIVE of:
     - The workload inspection PSA level (from step 2)
     - The CSV checker PSA level (from step 3)
   - Present findings in this format:
     - Bundle image reference
     - Overall PSA level from workload inspection
     - CSV PSA level (if CSV checker was run)
     - **Most restrictive allowed PSA level**: the more restrictive of the two above
   - If the PSA levels do not match between workload inspection and CSV checker:
     - Identify which component is more permissive (less restrictive)
     - Note that the more permissive component needs inspection to determine if the PSA level is as expected
     - If workload inspection is more permissive: other bundle manifests need inspection
     - If CSV is more permissive: the ClusterServiceVersion needs inspection
   - If both are `restricted`: no further action needed - bundle is fully compliant
   - Clean up the temporary directory when done

## Expected Input

The user should provide either:
- A registry+v1 operator bundle image reference (e.g., `quay.io/example/bundle:v1.0.0`)
- A File Based Catalog (FBC) image reference (e.g., `quay.io/example/catalog:v4.15`) along with a package or bundle name to analyze
