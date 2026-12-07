require "digest"
class Cache
  # OpenSSL::PKey::RSA.new appears only here in a comment
  def etag(body)
    Digest::MD5.hexdigest(body)
  end
end
