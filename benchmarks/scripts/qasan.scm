;;; Native QASAN pair for temporary campaigns.  Resolve once per campaign,
;;; outside the per-subject Guix shell, so every subject uses one snapshot.
(use-modules (guix gexp)
             (guix git-download)
             (guix packages)
             (guix utils)
             (loftix emulation)
             (srfi srfi-1))

(define checkout
  (canonicalize-path
   (string-append (dirname (current-filename)) "/../../utils/binradar-aflplusplus")))

;; Include working-tree edits to versioned files, not local build products or
;; unrelated firmware submodules. Guix provides Meson, Capstone and libslirp.
(define source-directories
  (map (lambda (path) (string-append checkout "/" path))
       '("qemu_mode/libqasan" "qemu_mode/qemuafl"
         "qemu_mode/qemuafl/ui/keycodemapdb"
         "qemu_mode/qemuafl/tests/fp/berkeley-softfloat-3"
         "qemu_mode/qemuafl/tests/fp/berkeley-testfloat-3")))

(define source-predicates
  (map (lambda (directory)
         (or (git-predicate directory #:recursive? #f)
             (error "Cannot read QASAN sources; initialize submodules" directory)))
       source-directories))

(define imported-headers '("config.h" "cmplog.h" "snapshot-inl.h" "types.h"))
(define source-paths
  (append source-directories
          (list checkout (string-append checkout "/qemu_mode")
                (string-append checkout "/include"))
          (map (lambda (name) (string-append checkout "/include/" name)) imported-headers)))

(define (source-file? file stat)
  (or (member file source-paths)
      (any (lambda (tracked?) (tracked? file stat)) source-predicates)))

(define base qemu-for-binradar-stacktrace)
(define upstream (package-source base))

(package
  (inherit base)
  (name "binradar-checkout-qasan")
  (version "5.2.50-checkout")
  (source (local-file checkout "binradar-qasan-source"
                      #:recursive? #t #:select? source-file?))
  (arguments
   (substitute-keyword-arguments (package-arguments base)
     ((#:phases phases)
      #~(modify-phases #$phases
          (add-after 'unpack 'prepare-checkout
            (lambda _
              (chdir "qemu_mode/qemuafl")
              ;; Replacing the origin also replaces its compatibility fixes.
              (for-each (lambda (patch) (invoke "patch" "-p1" "-i" patch))
                        (list #$@(map (lambda (path) (local-file path))
                                      (origin-patches upstream))))
              #$(origin-snippet upstream)
              (for-each (lambda (name)
                          (copy-file (string-append "../../include/" name)
                                     (string-append "qemuafl/imported/" name)))
                        '#$imported-headers)))
          (add-after 'build 'build-libqasan
            (lambda _
              (invoke "make" "-C" "../libqasan" #$(string-append "CC=" (cc-for-target)))))
          (add-after 'install 'install-pair
            (lambda _
              (let ((bin (string-append #$output "/bin")))
                (rename-file (string-append bin "/qemu-x86_64")
                             (string-append bin "/afl-qemu-trace"))
                (install-file "../../libqasan.so" bin)))))))))
