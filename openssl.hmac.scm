(module
 openssl.hmac
 (
  hmac-sha256
  )

 (import scheme)
 (import chicken.base
	 chicken.blob
	 chicken.foreign)

 #>
 #include <openssl/hmac.h>
 #include <openssl/err.h>
 #include <openssl/evp.h>
 <#

 (define %hmac-sha256-into
   (foreign-lambda*
    int
    ((blob key) (int keylen)
     (blob data) (unsigned-long datalen)
     (blob out))
    "unsigned int mdlen = 0;
     if (!HMAC(EVP_sha256(),
               (const void*)key, keylen,
               (const unsigned char*)data, (size_t)datalen,
               (unsigned char*)out, &mdlen)) {
       C_return(0);
     }
     C_return((int)mdlen);"))

 (define (hmac-sha256 key-bytes msg-bytes)
   (let* ((out (make-blob 32))
          (n (%hmac-sha256-into
              key-bytes (blob-size key-bytes)
              msg-bytes (blob-size msg-bytes)
              out)))
     (if (= n 32) out (error "OpenSSL HMAC(EVP_sha256) failed"))))
 )
