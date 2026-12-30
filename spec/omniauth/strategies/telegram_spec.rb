RSpec.describe OmniAuth::Strategies::Telegram do
  let(:session) { {} }
  let(:bot_secret) { 'some-secret' }
  let(:app) { ->(env) { [200, { 'content-type' => 'text/plain' }, [env.fetch('omniauth.auth').uid]] } }
  let(:strategy) { described_class.new(app, 'test-bot', bot_secret, full_host: 'https://example.org') }
  let(:callback_path) { '/auth/telegram/callback' }

  def start_login
    token = Rack::Protection::AuthenticityToken.token(session)
    env = Rack::MockRequest.env_for('/auth/telegram', method: 'POST', params: { authenticity_token: token })
    env['rack.session'] = session
    response = Rack::MockResponse.new(*strategy.call(env))
    expect(response.status).to eq(200)
    response.body[/data-auth-url="([^"]+)"/, 1]
  end

  def callback(url, params, browser_session = session)
    uri = URI(url)
    uri.query = [uri.query, Rack::Utils.build_query(params)].compact.join('&')
    env = Rack::MockRequest.env_for(uri.to_s)
    env['rack.session'] = browser_session
    Rack::MockResponse.new(*strategy.call(env))
  end

  def signed_response(auth_date: Time.now.to_i)
    params = { 'id' => '123' }
    params['auth_date'] = auth_date unless auth_date.nil?
    params.merge('hash' => described_class.calculate_signature(bot_secret, params))
  end

  def expect_failure(response, message)
    expect(response.status).to eq(302)
    expect(URI(response['location']).path).to eq('/auth/failure')
    expect(Rack::Utils.parse_query(URI(response['location']).query)).to include('message' => message)
  end

  it 'generates proper comparison strings' do
    params = {
      'id' => '123',
      'first_name' => 'Peter',
      'last_name' => 'Schröder',
      'username' => 'phoet',
      'photo_url' => 'https://t.me/i/userpic/WJttaJe1j3HW94IZtuRKrFo.jpg',
      'auth_date' => 1618082582,
    }
    string = OmniAuth::Strategies::Telegram.generate_comparison_string(params)
    expect(string).to eql("auth_date=1618082582\nfirst_name=Peter\nid=123\nlast_name=Schröder\nphoto_url=https://t.me/i/userpic/WJttaJe1j3HW94IZtuRKrFo.jpg\nusername=phoet")

    params.delete('username')
    string = OmniAuth::Strategies::Telegram.generate_comparison_string(params)
    expect(string).to eql("auth_date=1618082582\nfirst_name=Peter\nid=123\nlast_name=Schröder\nphoto_url=https://t.me/i/userpic/WJttaJe1j3HW94IZtuRKrFo.jpg")
  end

  it 'generates proper hashes' do
    params = {
      'id' => '123',
      'first_name' => 'Peter',
      'last_name' => 'Schröder',
      'username' => 'phoet',
      'photo_url' => 'https://t.me/i/userpic/WJttaJe1j3HW94IZtuRKrFo.jpg',
      'auth_date' => 1618082582,
    }
    hash = OmniAuth::Strategies::Telegram.calculate_signature('some-secret', params)
    expect(hash).to eql('5bac88a895baea8401e72719de63bc42e716313056533c38ce5033edb714b5c0')
  end

  it 'requires state on the callback' do
    expect_failure(callback(callback_path, signed_response), 'csrf_detected')
  end

  it 'requires the session that started authentication' do
    expect_failure(callback(start_login, signed_response, {}), 'csrf_detected')
  end

  it 'renders a callback URL with the configured host and a 192-bit state' do
    url = URI(start_login)

    expect(url).to have_attributes(scheme: 'https', host: 'example.org', path: callback_path)
    expect(Rack::Utils.parse_query(url.query)).to match('state' => /\A[0-9a-f]{48}\z/)
  end

  it 'accepts the callback once in the originating session' do
    url = start_login
    params = signed_response

    expect(callback(url, params).body).to eq('123')
    expect_failure(callback(url, params), 'csrf_detected')
  end

  it 'keeps callbacks from two authentication requests independent' do
    first_url = start_login
    second_url = start_login

    expect(first_url).not_to eq(second_url)
    expect(callback(first_url, signed_response).status).to eq(200)
    expect(callback(second_url, signed_response).status).to eq(200)
  end

  it 'fails when required Telegram fields are missing' do
    expect_failure(callback(start_login, {}), 'field_missing')
  end

  it 'fails when the signature is incorrect' do
    expect_failure(callback(start_login, signed_response.merge('hash' => 'invalid')), 'signature_mismatch')
  end

  it 'rejects a signed response with no timestamp' do
    expect_failure(callback(start_login, signed_response(auth_date: nil)), 'session_expired')
  end

  describe 'response expiration' do
    let(:now) { Time.utc(2026, 1, 1, 12) }

    before do
      allow(Time).to receive(:now).and_return(now)
    end

    it 'accepts a response exactly at the configured age limit' do
      strategy.options.expiration_time = '900'

      expect(callback(start_login, signed_response(auth_date: now.to_i - 900)).status).to eq(200)
    end

    it 'rejects a response one second beyond the configured age limit' do
      strategy.options.expiration_time = 900

      expect_failure(callback(start_login, signed_response(auth_date: now.to_i - 901)), 'session_expired')
    end

    it 'expires responses after 24 hours by default' do
      expect(callback(start_login, signed_response(auth_date: now.to_i - 86_400)).status).to eq(200)
      expect_failure(callback(start_login, signed_response(auth_date: now.to_i - 86_401)), 'session_expired')
    end
  end
end
