#lang racket/base

(require rackunit ed25519 racket/match)

;; Use a recognizable dummy seed; never log real private keys.
(define seed #"0123456789abcdef0123456789abcdef")
(define pk (secret->public seed))
(define kp (ed25519-keypair pk seed))

;; Preserve construction, accessors, match and structural equality.
(check-equal? (keypair-secret kp) seed)
(check-equal? (keypair-public kp) pk)
(check-equal? kp (ed25519-keypair (bytes-copy pk) (bytes-copy seed)))
(check-equal? (match kp [(ed25519-keypair p s) (list p s)])
              (list pk seed))

;; All standard printer modes must omit the seed, including nested output.
(for ([fmt (in-list '("~a" "~s" "~v"))])
  (check-equal? (format fmt kp) "#<ed25519-keypair>")
  (check-false (regexp-match? #rx"0123456789abcdef" (format fmt (list kp)))))

(define malformed #"private-seed-marker")
(define (redacted-contract? e)
  (and (exn:fail:contract? e)
       (not (regexp-match? #rx"private-seed-marker" (exn-message e)))))
(check-exn redacted-contract? (lambda () (secret->public malformed)))
(check-exn redacted-contract? (lambda () (sign #"message" malformed)))
(check-exn redacted-contract? (lambda () (secret->public "private-seed-marker")))
(check-exn redacted-contract? (lambda () (sign #"message" "private-seed-marker")))
