<?php
// openssl_pkey_new() only appears in this comment
function etag($body) {
  return md5($body); // etag
}
