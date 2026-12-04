#lang racket/base

(require rackunit
         racket/list
         racket/match
         racket/runtime-path
         ed25519
         (only-in ed25519/private/encode bytes->point bytes->scalar L)
         (only-in ed25519/private/group pt-add pt-scalar-mult pt=? identity)
         ed25519/private/sha512
         "support/hex.rkt")

;; The vendored corpus is pinned, so normal tests never need network access.
(define-runtime-path corpus "data/wycheproof-ed25519.rktd")
(define cases
  (call-with-input-file corpus
    (lambda (in)
      (define datum (read in))
      (unless (eof-object? (read in))
        (error 'wycheproof "unexpected trailing fixture data"))
      datum)))

(check-equal? (length cases) 210)
(check-equal? (sort (map car cases) <) (range 1 211))
(check-equal? (count (lambda (c) (eq? (cadr c) 'valid)) cases) 117)
(check-equal? (count (lambda (c) (eq? (cadr c) 'invalid)) cases) 64)
(check-equal? (count (lambda (c) (eq? (cadr c) 'acceptable)) cases) 29)

;; Wycheproof marks mixed-order signatures acceptable when the cofactored
;; equation holds. This library uses the full (cofactorless) equation.
;; Given cofactored equality, full equality is equivalent to a zero
;; torsion component. Multiplying by L projects onto torsion (up to
;; an invertible factor); k may then be reduced modulo 8.
;; This policy check reuses the internal point and hash primitives, but
;; derives the expected result from the torsion component, not verify.
(define (mixed-order-expected msg sig pk)
  (define r-bytes (subbytes sig 0 32))
  (define r (bytes->point r-bytes))
  (define a (bytes->point pk))
  (define k (bytes->scalar (sha512 (bytes-append r-bytes pk msg))))
  (define torsion-a (pt-scalar-mult L a))
  (check-false (pt=? identity torsion-a)
               "fixture has a nonzero torsion component")
  (pt=? identity
        (pt-add (pt-scalar-mult L r)
                (pt-scalar-mult (modulo k 8) torsion-a))))

(for ([c (in-list cases)])
  (match-define (list id result flags pk-hex msg-hex sig-hex) c)
  (define pk (hex->bytes pk-hex))
  (define msg (hex->bytes msg-hex))
  (define sig (hex->bytes sig-hex))
  (define label (format "Wycheproof tcId ~a (~a ~a)" id result flags))
  (cond
    [(or (not (= (bytes-length sig) signature-length))
         (not (= (bytes-length pk) public-key-length)))
     (check-eq? result 'invalid label)
     (check-exn exn:fail:contract? (lambda () (verify msg sig pk)) label)]
    [else
     (case result
       [(valid) (check-true (verify msg sig pk) label)]
       [(invalid) (check-false (verify msg sig pk) label)]
       [(acceptable)
        (cond
          [(memq 'SmallOrderPublicKey flags)
           (check-false (verify msg sig pk) label)]
          [(memq 'MixedOrderPublicKey flags)
           (check-equal? (verify msg sig pk)
                         (mixed-order-expected msg sig pk)
                         label)]
          [else (error 'wycheproof "unknown acceptable policy: ~a" label)])]
       [else (error 'wycheproof "unknown result: ~a" label)])]))
