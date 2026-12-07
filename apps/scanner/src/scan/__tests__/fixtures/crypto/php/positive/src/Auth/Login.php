<?php
function make_key() {
  return openssl_pkey_new(["private_key_bits" => 1024, "private_key_type" => OPENSSL_KEYTYPE_RSA]);
}
function check_password($password, $hash) {
  return md5($password) === $hash;
}
function legacy($data, $key) {
  return openssl_encrypt($data, "des-ede3-cbc", $key, 0, "12345678");
}
