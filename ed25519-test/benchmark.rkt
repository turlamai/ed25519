#lang racket/base

;; Opt-in benchmark. Importing or testing this module does not run it.
(require racket/list
         ed25519)

(provide benchmark)

(define (percentile sorted p)
  (list-ref sorted (sub1 (max 1 (ceiling (* p (length sorted)))))))

(define (measure thunk samples warmup)
  (for ([_ (in-range warmup)]) (thunk))
  (collect-garbage)
  (define timings
    (sort
     (for/list ([_ (in-range samples)])
       (define start (current-inexact-monotonic-milliseconds))
       (thunk)
       (- (current-inexact-monotonic-milliseconds) start))
     <))
  (values (percentile timings 1/2)
          (percentile timings 95/100)))

;; Fixed synthetic seed and deterministic messages; no production secrets.
;; Key derivation, signing and verification are separately measured.
;; Wall-clock samples include normal GC and scheduler effects.
(define (benchmark #:samples [samples 100] #:warmup [warmup 10]
                   #:sizes [sizes '(0 32 1024 4096)])
  (unless (exact-positive-integer? samples)
    (raise-argument-error 'benchmark "exact-positive-integer?" samples))
  (unless (exact-nonnegative-integer? warmup)
    (raise-argument-error 'benchmark "exact-nonnegative-integer?" warmup))
  (unless (and (list? sizes) (andmap exact-nonnegative-integer? sizes))
    (raise-argument-error 'benchmark "(listof exact-nonnegative-integer?)" sizes))
  (define seed (make-bytes 32 7))
  (define public (secret->public seed))
  (define (row operation size thunk)
    (define-values (p50 p95) (measure thunk samples warmup))
    (list operation size p50 p95))
  (cons
   (row 'derive 0 (lambda () (secret->public seed)))
   (append*
    (for/list ([size (in-list sizes)])
      (define msg (make-bytes size 97))
      (define sig (sign msg seed))
      (unless (verify msg sig public)
        (error 'benchmark "fixture verification failed for ~a bytes" size))
      (list
       (row 'sign size (lambda () (sign msg seed)))
       (row 'verify size
            (lambda ()
              (unless (verify msg sig public)
                (error 'benchmark "verification failed")))))))))

(module+ main
  (require racket/cmdline racket/format)
  (define samples 100)
  (define warmup 10)
  (command-line
   #:program "ed25519 benchmark"
   #:once-each
   [("--samples") n "Samples per operation" (set! samples (string->number n))]
   [("--warmup") n "Warm-up calls per operation" (set! warmup (string->number n))])
  (printf "Racket ~a (~a), OS ~a, machine ~a\n"
          (version) (system-type 'vm) (system-type 'os) (system-type 'machine))
  (printf "samples=~a warmup=~a, elapsed milliseconds\n" samples warmup)
  (displayln "operation,message_bytes,p50_ms,p95_ms")
  (for ([r (in-list (benchmark #:samples samples #:warmup warmup))])
    (printf "~a,~a,~a,~a\n" (car r) (cadr r)
            (~r (caddr r) #:precision '(= 3))
            (~r (cadddr r) #:precision '(= 3)))))

(module+ test
  (require rackunit)
  (define rows (benchmark #:samples 2 #:warmup 0 #:sizes '(0 32)))
  (check-equal? (map car rows) '(derive sign verify sign verify))
  (check-equal? (map cadr rows) '(0 0 0 32 32))
  (for ([r (in-list rows)])
    (check-true (<= 0 (caddr r) (cadddr r))))
  (check-exn exn:fail:contract? (lambda () (benchmark #:samples 0)))
  (check-exn exn:fail:contract? (lambda () (benchmark #:warmup -1)))
  (check-exn exn:fail:contract? (lambda () (benchmark #:sizes '(32 -1)))))
