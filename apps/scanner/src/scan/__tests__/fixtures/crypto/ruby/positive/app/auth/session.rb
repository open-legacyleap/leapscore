require "openssl"
require "digest"
class Session
  def keys
    OpenSSL::PKey::RSA.new(1024)
  end
  def password_digest(password)
    Digest::MD5.hexdigest(password)
  end
  def legacy
    OpenSSL::Cipher.new("des-ede3-cbc")
  end
end
