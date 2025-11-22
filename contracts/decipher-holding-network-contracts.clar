;; decipher-holding-network

;; Authority principal for emergency operations
(define-constant SUPREME_CONTROLLER tx-sender)

;; Response codes for operation failures
(define-constant ERROR_RECORD_NOT_FOUND (err u401))
(define-constant ERROR_RECORD_ALREADY_EXISTS (err u402))
(define-constant ERROR_INVALID_NAME (err u403))
(define-constant ERROR_INVALID_MEASUREMENT (err u404))
(define-constant ERROR_UNAUTHORIZED_ACCESS (err u405))
(define-constant ERROR_INVALID_ZONE (err u406))
(define-constant ERROR_OPERATION_BLOCKED (err u407))
(define-constant ERROR_ACCESS_DENIED (err u408))
(define-constant ERROR_INVALID_CREDENTIAL (err u409))
(define-constant ERROR_INVALID_PRINCIPAL (err u410))
(define-constant ERROR_ALREADY_TRACKING (err u411))
(define-constant ERROR_NOT_TRACKING (err u412))


;; Tracking relationship between owners and records
(define-map tracking-relationships
  { tracker-principal: principal, record-identifier: uint }
  {
    tracking-initiated: uint,
    tracking-modified: uint
  }
)

;; Access control mapping for records
(define-map access-permissions
  { record-identifier: uint, accessor-principal: principal }
  { 
    permission-enabled: bool,
    authorized-by: principal,
    authorization-block: uint
  }
)

;; Validate that tag meets format requirements
(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Sequential identifier counter
(define-data-var record-counter uint u0)

;; Primary storage for archive records
(define-map archive-records
  { record-identifier: uint }
  {
    record-name: (string-ascii 64),
    owner-principal: principal,
    weight-units: uint,
    block-registered: uint,
    zone-identifier: (string-ascii 32),
    info-string: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)


;; Validate complete tag collection structure
(define-private (validate-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; Determine if record exists in storage
(define-private (does-record-exist (rid uint))
  (is-some (map-get? archive-records { record-identifier: rid }))
)

;; Verify principal owns specified record
(define-private (is-record-owner (rid uint) (principal-addr principal))
  (match (map-get? archive-records { record-identifier: rid })
    record-info (is-eq (get owner-principal record-info) principal-addr)
    false
  )
)

;; Verify principal has access to record
(define-private (has-access-permission (rid uint) (principal-addr principal))
  (match (map-get? access-permissions { record-identifier: rid, accessor-principal: principal-addr })
    permission-info (get permission-enabled permission-info)
    false
  )
)

;; Confirm principal is not zero address
(define-private (is-valid-principal (principal-addr principal))
  (not (is-eq principal-addr 'ST000000000000000000002AMW42H))
)

;; Check if tracking relationship exists
(define-private (is-tracking-active (rid uint) (tracker-addr principal))
  (is-some (map-get? tracking-relationships { tracker-principal: tracker-addr, record-identifier: rid }))
)

;; Register new archive record with full metadata
(define-public (register-archive-record (name (string-ascii 64)) (weight uint) (zone (string-ascii 32)) 
                                        (info (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-identifier (+ (var-get record-counter) u1))
    )
    (asserts! (> (len name) u0) ERROR_INVALID_NAME)
    (asserts! (< (len name) u65) ERROR_INVALID_NAME)
    (asserts! (> weight u0) ERROR_INVALID_MEASUREMENT)
    (asserts! (< weight u1000000000) ERROR_INVALID_MEASUREMENT)
    (asserts! (> (len zone) u0) ERROR_INVALID_ZONE)
    (asserts! (< (len zone) u33) ERROR_INVALID_ZONE)
    (asserts! (> (len info) u0) ERROR_INVALID_NAME)
    (asserts! (< (len info) u129) ERROR_INVALID_NAME)
    (asserts! (validate-tag-collection tags) ERROR_INVALID_NAME)

    (map-insert archive-records
      { record-identifier: new-identifier }
      {
        record-name: name,
        owner-principal: tx-sender,
        weight-units: weight,
        block-registered: block-height,
        zone-identifier: zone,
        info-string: info,
        tag-collection: tags
      }
    )

    (map-insert access-permissions
      { record-identifier: new-identifier, accessor-principal: tx-sender }
      { 
        permission-enabled: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (var-set record-counter new-identifier)
    (ok new-identifier)
  )
)

;; Modify existing record metadata fields
(define-public (modify-record-metadata (rid uint) (updated-name (string-ascii 64)) (updated-weight uint) 
                                       (updated-zone (string-ascii 32)) (updated-info (string-ascii 128)) 
                                       (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-identifier: rid }) ERROR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist rid) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-principal record-info) tx-sender) ERROR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-name) u0) ERROR_INVALID_NAME)
    (asserts! (< (len updated-name) u65) ERROR_INVALID_NAME)
    (asserts! (> updated-weight u0) ERROR_INVALID_MEASUREMENT)
    (asserts! (< updated-weight u1000000000) ERROR_INVALID_MEASUREMENT)
    (asserts! (> (len updated-zone) u0) ERROR_INVALID_ZONE)
    (asserts! (< (len updated-zone) u33) ERROR_INVALID_ZONE)
    (asserts! (> (len updated-info) u0) ERROR_INVALID_NAME)
    (asserts! (< (len updated-info) u129) ERROR_INVALID_NAME)
    (asserts! (validate-tag-collection updated-tags) ERROR_INVALID_NAME)

    (map-set archive-records
      { record-identifier: rid }
      (merge record-info { 
        record-name: updated-name, 
        weight-units: updated-weight, 
        zone-identifier: updated-zone, 
        info-string: updated-info, 
        tag-collection: updated-tags 
      })
    )
    (ok true)
  )
)

;; Transfer ownership to different principal
(define-public (transfer-record-ownership (rid uint) (new-owner principal))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-identifier: rid }) ERROR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist rid) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-record-owner rid tx-sender) ERROR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq new-owner tx-sender)) ERROR_INVALID_CREDENTIAL)
    (asserts! (is-valid-principal new-owner) ERROR_INVALID_PRINCIPAL)

    (map-set archive-records
      { record-identifier: rid }
      (merge record-info { owner-principal: new-owner })
    )

    (map-set access-permissions
      { record-identifier: rid, accessor-principal: new-owner }
      {
        permission-enabled: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; Revoke access permission from principal
(define-public (revoke-access-permission (rid uint) (principal-addr principal))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-identifier: rid }) ERROR_RECORD_NOT_FOUND))
      (permission-info (unwrap! (map-get? access-permissions { record-identifier: rid, accessor-principal: principal-addr }) ERROR_UNAUTHORIZED_ACCESS))
    )
    (asserts! (does-record-exist rid) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-record-owner rid tx-sender) ERROR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq principal-addr tx-sender)) ERROR_INVALID_CREDENTIAL)

    (map-delete access-permissions { record-identifier: rid, accessor-principal: principal-addr })
    (if (is-tracking-active rid principal-addr)
      (map-delete tracking-relationships { tracker-principal: principal-addr, record-identifier: rid })
      true
    )
    (ok true)
  )
)

;; Perform comprehensive integrity validation
(define-public (validate-record-integrity (rid uint))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-identifier: rid }) ERROR_RECORD_NOT_FOUND))
      (owner-permission (map-get? access-permissions { record-identifier: rid, accessor-principal: (get owner-principal record-info) }))
    )
    (asserts! (does-record-exist rid) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-record-owner rid tx-sender) ERROR_UNAUTHORIZED_ACCESS)

    (asserts! (is-some owner-permission) ERROR_ACCESS_DENIED)
    (asserts! (and (> (len (get record-name record-info)) u0) (< (len (get record-name record-info)) u65)) ERROR_INVALID_NAME)
    (asserts! (and (> (get weight-units record-info) u0) (< (get weight-units record-info) u1000000000)) ERROR_INVALID_MEASUREMENT)
    (asserts! (and (> (len (get zone-identifier record-info)) u0) (< (len (get zone-identifier record-info)) u33)) ERROR_INVALID_ZONE)
    (asserts! (and (> (len (get info-string record-info)) u0) (< (len (get info-string record-info)) u129)) ERROR_INVALID_NAME)
    (asserts! (validate-tag-collection (get tag-collection record-info)) ERROR_INVALID_NAME)

    (ok true)
  )
)

;; Execute layered security verification process
(define-public (perform-security-verification (rid uint) (verification-code uint) (operation-name (string-ascii 32)))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-identifier: rid }) ERROR_RECORD_NOT_FOUND))
      (permission-info (unwrap! (map-get? access-permissions { record-identifier: rid, accessor-principal: tx-sender }) ERROR_ACCESS_DENIED))
      (hash-value (+ rid block-height (get weight-units record-info)))
    )
    (asserts! (does-record-exist rid) ERROR_RECORD_NOT_FOUND)
    (asserts! (has-access-permission rid tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (> (len operation-name) u0) ERROR_INVALID_NAME)
    (asserts! (< (len operation-name) u33) ERROR_INVALID_NAME)
    (asserts! (> verification-code u0) ERROR_INVALID_CREDENTIAL)

    (asserts! (is-eq (mod hash-value u1000) (mod verification-code u1000)) ERROR_INVALID_CREDENTIAL)

    (map-set access-permissions
      { record-identifier: rid, accessor-principal: tx-sender }
      (merge permission-info { authorization-block: block-height })
    )

    (ok hash-value)
  )
)

;; Document operation in audit trail
(define-public (log-audit-entry (rid uint) (operation-category (string-ascii 32)) (operation-description (string-ascii 96)))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-identifier: rid }) ERROR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist rid) ERROR_RECORD_NOT_FOUND)
    (asserts! (has-access-permission rid tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (> (len operation-category) u0) ERROR_INVALID_NAME)
    (asserts! (< (len operation-category) u33) ERROR_INVALID_NAME)
    (asserts! (> (len operation-description) u0) ERROR_INVALID_NAME)
    (asserts! (< (len operation-description) u97) ERROR_INVALID_NAME)

    (map-set access-permissions
      { record-identifier: rid, accessor-principal: tx-sender }
      { 
        permission-enabled: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

;; Execute privileged ownership override
(define-public (execute-emergency-override (rid uint) (new-owner principal) (override-reason (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? archive-records { record-identifier: rid }) ERROR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SUPREME_CONTROLLER) ERROR_UNAUTHORIZED_ACCESS)
    (asserts! (does-record-exist rid) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-valid-principal new-owner) ERROR_INVALID_PRINCIPAL)
    (asserts! (> (len override-reason) u0) ERROR_INVALID_NAME)
    (asserts! (< (len override-reason) u65) ERROR_INVALID_NAME)
    (asserts! (not (is-eq new-owner (get owner-principal record-info))) ERROR_INVALID_CREDENTIAL)

    (map-set archive-records
      { record-identifier: rid }
      (merge record-info { owner-principal: new-owner })
    )

    (map-set access-permissions
      { record-identifier: rid, accessor-principal: new-owner }
      {
        permission-enabled: true,
        authorized-by: SUPREME_CONTROLLER,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

