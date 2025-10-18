(module
 openssl.hmac
 (
  hmac-sha256
  sha256-string
  )

 (import scheme)
 (import chicken.base
	 chicken.blob
	 chicken.foreign)

 #>
 #include <openssl/hmac.h>
 #include <openssl/err.h>
 #include <openssl/evp.h>
 #include <openssl/sha.h>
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

 (define sha256-string
   (foreign-lambda* c-string ((c-string input))
     "EVP_MD_CTX *mdctx;"
     "const EVP_MD *md;"
     "unsigned char hash[EVP_MAX_MD_SIZE];"
     "unsigned int hash_len;"
     "char *hex_string = (char*)C_alloc(EVP_MAX_MD_SIZE * 2 + 1);"
     "int i;"
     ""
     "if (input == NULL) {"
     "  C_return(NULL);"
     "}"
     ""
     "md = EVP_sha256();"
     "mdctx = EVP_MD_CTX_new();"
     "if (mdctx == NULL) {"
     "  C_return(NULL);"
     "}"
     ""
     "EVP_DigestInit_ex(mdctx, md, NULL);"
     "EVP_DigestUpdate(mdctx, input, strlen(input));"
     "EVP_DigestFinal_ex(mdctx, hash, &hash_len);"
     "EVP_MD_CTX_free(mdctx);"
     ""
     "/* Convert to hex string */"
     "for(i = 0; i < hash_len; i++) {"
     "  sprintf(hex_string + (i * 2), \"%02x\", hash[i]);"
     "}"
     "hex_string[hash_len * 2] = 0;"
     ""
     "C_return(hex_string);"))

 (define (hmac-sha256 key-bytes msg-bytes)
   (let* ((out (make-blob 32))
          (n (%hmac-sha256-into
              key-bytes (blob-size key-bytes)
              msg-bytes (blob-size msg-bytes)
              out)))
     (if (= n 32) out (error "OpenSSL HMAC(EVP_sha256) failed"))))
 )
