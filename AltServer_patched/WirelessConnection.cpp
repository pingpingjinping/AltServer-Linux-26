#include "WirelessConnection.h"
#include "WirelessSocketIO.hpp"

#include <WinSock2.h>
#include <cpprest/json.h>

#define odslog(msg) { std::stringstream ss; ss << msg << std::endl; OutputDebugStringA(ss.str().c_str()); }

#include "ServerError.hpp"

namespace {
constexpr int kWirelessSocketIdleTimeoutMs = 60000;
}

WirelessConnection::WirelessConnection(int socket) : _socket(socket)
{
}

WirelessConnection::~WirelessConnection()
{
	this->Disconnect();
}

void WirelessConnection::Disconnect()
{
	wireless_socket_close(_socket);
}

pplx::task<void> WirelessConnection::SendData(std::vector<unsigned char>& data)
{
	return pplx::create_task([this, data]() {
		auto result = wireless_socket_send_all(
			_socket,
			data.data(),
			data.size(),
			kWirelessSocketIdleTimeoutMs);
		if (result.status != WirelessSocketIOStatus::Ok)
		{
			odslog("WirelessConnection send failed (" << wireless_socket_io_status_name(result.status)
				<< ", errno=" << result.errnum << ", sent " << result.transferred << " of " << data.size() << " bytes)");
			this->Disconnect();
			throw ServerError(ServerErrorCode::LostConnection);
		}

		std::cout << "Sent Data: " << result.transferred << " Bytes" << std::endl;
	});
}

pplx::task<std::vector<unsigned char>> WirelessConnection::ReceiveData(int size)
{
	return pplx::create_task([this, size]() {
		if (size < 0)
		{
			throw ServerError(ServerErrorCode::InvalidRequest);
		}

		std::vector<unsigned char> data;
		auto result = wireless_socket_recv_exact(
			_socket,
			static_cast<size_t>(size),
			data,
			kWirelessSocketIdleTimeoutMs);
		if (result.status != WirelessSocketIOStatus::Ok)
		{
			odslog("WirelessConnection recv failed (" << wireless_socket_io_status_name(result.status)
				<< ", errno=" << result.errnum << ", received " << result.transferred << " of " << size << " bytes)");
			this->Disconnect();
			throw ServerError(ServerErrorCode::LostConnection);
		}

		return data;
	});
}

int WirelessConnection::socket() const
{
	return _socket.load(std::memory_order_acquire);
}