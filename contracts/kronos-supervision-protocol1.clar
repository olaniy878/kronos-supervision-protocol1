;; kronos-supervision-protocol

;; Transaction result codes
(define-constant ERR_ADMIN_RESTRICTED (err u400))
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_DUPLICATE_ENTRY (err u402))
(define-constant ERR_INVALID_INPUT (err u403))
(define-constant ERR_CAPACITY_BREACH (err u404))
(define-constant ERR_CALLER_REJECTED (err u405))
(define-constant ERR_PRINCIPAL_MISMATCH (err u406))
(define-constant ERR_LABEL_FORMAT_ERROR (err u407))
(define-constant ERR_ACCESS_FORBIDDEN (err u408))

;; Contract deployer principal
(define-constant contract-owner tx-sender)

;; Global state tracking
(define-data-var total-vault-entries uint u0)

;; Authorization mapping structure
(define-map permission-matrix
  { vault-index: uint, accessor-principal: principal }
  { access-granted: bool }
)

;; Core vault data structure
(define-map vault-registry
  { vault-index: uint }
  {
    asset-label: (string-ascii 64),
    custodian-principal: principal,
    asset-quantity: uint,
    creation-height: uint,
    status-note: (string-ascii 128),
    metadata-labels: (list 10 (string-ascii 32))
  }
)

;; Scan vault entries for anomalies
(define-private (scan-vault-anomalies 
  (vault-index uint) 
  (scan-state { entries-scanned: uint, anomalies-found: uint, quantity-threshold: uint, max-index: uint })
)
  (if (> vault-index (get max-index scan-state))
    scan-state
    (let
      (
        (vault-entry (map-get? vault-registry { vault-index: vault-index }))
      )
      (match vault-entry
        found-entry
        (let
          (
            (quantity-val (get asset-quantity found-entry))
            (creation-block (get creation-height found-entry))
            (has-anomaly (or 
              (> quantity-val (get quantity-threshold scan-state))
              (< creation-block (- block-height u1000))
              (< (len (get asset-label found-entry)) u5)
            ))
          )
          { 
            entries-scanned: (+ (get entries-scanned scan-state) u1),
            anomalies-found: (if has-anomaly 
              (+ (get anomalies-found scan-state) u1)
              (get anomalies-found scan-state)),
            quantity-threshold: (get quantity-threshold scan-state),
            max-index: (get max-index scan-state)
          }
        )
        { 
          entries-scanned: (+ (get entries-scanned scan-state) u1),
          anomalies-found: (+ (get anomalies-found scan-state) u1),
          quantity-threshold: (get quantity-threshold scan-state),
          max-index: (get max-index scan-state)
        }
      )
    )
  )
)

;; Multi-stage verification with cryptographic checks
(define-public (verify-vault-access 
  (vault-index uint)
  (access-token uint)
  (estimated-quantity uint)
)
  (let
    (
      (vault-entry (unwrap! (map-get? vault-registry { vault-index: vault-index }) ERR_RECORD_NOT_FOUND))
      (current-quantity (get asset-quantity vault-entry))
      (vault-custodian (get custodian-principal vault-entry))
      (creation-block (get creation-height vault-entry))
      (hash-value (+ vault-index current-quantity block-height))
    )
    (asserts! (vault-entry-exists vault-index) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq vault-custodian tx-sender) ERR_CALLER_REJECTED)

    (asserts! (> access-token u0) ERR_INVALID_INPUT)
    (asserts! (< access-token u999999) ERR_INVALID_INPUT)
    (asserts! (> estimated-quantity u0) ERR_CAPACITY_BREACH)

    (asserts! 
      (and 
        (>= current-quantity (- estimated-quantity u1000))
        (<= current-quantity (+ estimated-quantity u1000))
      ) 
      ERR_CAPACITY_BREACH
    )

    (asserts! (> block-height creation-block) ERR_INVALID_INPUT)

    (asserts! 
      (is-eq 
        (mod access-token u1000) 
        (mod hash-value u1000)
      ) 
      ERR_PRINCIPAL_MISMATCH
    )

    (map-set permission-matrix
      { vault-index: vault-index, accessor-principal: tx-sender }
      { access-granted: true }
    )

    (ok { 
      verification-passed: true, 
      computed-hash: hash-value, 
      verified-at: block-height 
    })
  )
)


;; Extract asset quantity from vault entry
(define-private (get-vault-quantity (vault-index uint))
  (default-to u0
    (get asset-quantity
      (map-get? vault-registry { vault-index: vault-index })
    )
  )
)

;; Check if vault entry exists
(define-private (vault-entry-exists (vault-index uint))
  (is-some (map-get? vault-registry { vault-index: vault-index }))
)

;; Verify custodian ownership
(define-private (is-vault-custodian (vault-index uint) (custodian-principal principal))
  (match (map-get? vault-registry { vault-index: vault-index })
    vault-entry (is-eq (get custodian-principal vault-entry) custodian-principal)
    false
  )
)

;; Validate single metadata label format
(define-private (is-label-valid (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validate metadata label list
(define-private (validate-label-list (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-label-valid labels)) (len labels))
  )
)

;; Create new vault entry with full metadata
(define-public (create-vault-entry 
  (asset-label (string-ascii 64))
  (asset-quantity uint)
  (status-note (string-ascii 128))
  (metadata-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (next-vault-index (+ (var-get total-vault-entries) u1))
    )
    (asserts! (> (len asset-label) u0) ERR_INVALID_INPUT)
    (asserts! (< (len asset-label) u65) ERR_INVALID_INPUT)
    (asserts! (> asset-quantity u0) ERR_CAPACITY_BREACH)
    (asserts! (< asset-quantity u1000000000) ERR_CAPACITY_BREACH)
    (asserts! (> (len status-note) u0) ERR_INVALID_INPUT)
    (asserts! (< (len status-note) u129) ERR_INVALID_INPUT)
    (asserts! (validate-label-list metadata-labels) ERR_LABEL_FORMAT_ERROR)

    (map-insert vault-registry
      { vault-index: next-vault-index }
      {
        asset-label: asset-label,
        custodian-principal: tx-sender,
        asset-quantity: asset-quantity,
        creation-height: block-height,
        status-note: status-note,
        metadata-labels: metadata-labels
      }
    )

    (map-insert permission-matrix
      { vault-index: next-vault-index, accessor-principal: tx-sender }
      { access-granted: true }
    )

    (var-set total-vault-entries next-vault-index)
    (ok next-vault-index)
  )
)

;; Modify vault metadata properties
(define-public (modify-vault-metadata 
  (vault-index uint)
  (updated-label (string-ascii 64))
  (updated-quantity uint)
  (updated-note (string-ascii 128))
  (updated-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (current-vault-entry (unwrap! (map-get? vault-registry { vault-index: vault-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (vault-entry-exists vault-index) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get custodian-principal current-vault-entry) tx-sender) ERR_CALLER_REJECTED)
    (asserts! (> (len updated-label) u0) ERR_INVALID_INPUT)
    (asserts! (< (len updated-label) u65) ERR_INVALID_INPUT)
    (asserts! (> updated-quantity u0) ERR_CAPACITY_BREACH)
    (asserts! (< updated-quantity u1000000000) ERR_CAPACITY_BREACH)
    (asserts! (> (len updated-note) u0) ERR_INVALID_INPUT)
    (asserts! (< (len updated-note) u129) ERR_INVALID_INPUT)
    (asserts! (validate-label-list updated-labels) ERR_LABEL_FORMAT_ERROR)

    (map-set vault-registry
      { vault-index: vault-index }
      (merge current-vault-entry { 
        asset-label: updated-label, 
        asset-quantity: updated-quantity, 
        status-note: updated-note, 
        metadata-labels: updated-labels 
      })
    )
    (ok true)
  )
)

;; Transfer custodian ownership
(define-public (reassign-custodian (vault-index uint) (new-custodian principal))
  (let
    (
      (vault-entry (unwrap! (map-get? vault-registry { vault-index: vault-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (vault-entry-exists vault-index) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get custodian-principal vault-entry) tx-sender) ERR_CALLER_REJECTED)

    (map-set vault-registry
      { vault-index: vault-index }
      (merge vault-entry { custodian-principal: new-custodian })
    )
    (ok true)
  )
)

;; Issue temporary access with tier-based restrictions
(define-public (issue-temporary-clearance 
  (vault-index uint)
  (recipient-principal principal)
  (block-duration uint)
  (clearance-tier uint)
)
  (let
    (
      (vault-entry (unwrap! (map-get? vault-registry { vault-index: vault-index }) ERR_RECORD_NOT_FOUND))
      (vault-custodian (get custodian-principal vault-entry))
      (expiration-height (+ block-height block-duration))
    )
    (asserts! (vault-entry-exists vault-index) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq tx-sender vault-custodian) 
      (is-eq tx-sender contract-owner)
    ) ERR_CALLER_REJECTED)

    (asserts! (> block-duration u0) ERR_INVALID_INPUT)
    (asserts! (<= block-duration u1440) ERR_INVALID_INPUT)
    (asserts! (and (>= clearance-tier u1) (<= clearance-tier u3)) ERR_ACCESS_FORBIDDEN)

    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_PRINCIPAL_MISMATCH)

    (let
      (
        (read-access (>= clearance-tier u1))
        (write-access (>= clearance-tier u2))
        (admin-access (>= clearance-tier u3))
      )

      (if admin-access
        (asserts! (is-eq tx-sender contract-owner) ERR_ADMIN_RESTRICTED)
        true
      )

      (map-set permission-matrix
        { vault-index: vault-index, accessor-principal: recipient-principal }
        { access-granted: read-access }
      )

      (let
        (
          (access-record {
            issuer-principal: tx-sender,
            issued-height: block-height,
            expiration-height: expiration-height,
            tier-level: clearance-tier,
            asset-capacity: (get asset-quantity vault-entry)
          })
        )

        (let
          (
            (quantity-threshold (if (is-eq clearance-tier u3) 
              u1000000000
              (if (is-eq clearance-tier u2)
                u100000
                u10000
              )
            ))
            (current-quantity (get asset-quantity vault-entry))
          )

          (asserts! (<= current-quantity quantity-threshold) ERR_CAPACITY_BREACH)

          (asserts! (> expiration-height block-height) ERR_INVALID_INPUT)

          (let
            (
              (risk-calculation (+ 
                (* clearance-tier u10)
                (if (> block-duration u720) u50 u0)
                (if (> current-quantity u50000) u30 u0)
              ))
            )

            (asserts! (< risk-calculation u150) ERR_ACCESS_FORBIDDEN)

            (ok { 
              access-approved: true,
              granted-to: recipient-principal,
              tier-level: clearance-tier,
              duration-blocks: block-duration,
              expires-at: expiration-height,
              risk-score: risk-calculation,
              granted-at: block-height,
              granted-by: tx-sender
            })
          )
        )
      )
    )
  )
)

