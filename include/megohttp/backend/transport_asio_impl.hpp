#ifndef MEGOHTTP_BACKEND_TRANSPORT_ASIO_IMPL_HPP_INCLUDED
#define MEGOHTTP_BACKEND_TRANSPORT_ASIO_IMPL_HPP_INCLUDED

// standalone Asio implementation of TcpStream.
//
// The same contract as the libuv backend: one outstanding read and one
// outstanding write at a time; every callback fires on the strand (the asio
// analogue of the libuv loop thread); the caller issues stream operations from
// within a post() so no thread-safety assumption is needed at the call site.
#include <megohttp/transport.hpp>
#include <megohttp/backend/executor_asio.hpp>

#if !MGHTTP_BACKEND_ASIO
#   error "transport_asio_impl.hpp requires MGHTTP_BACKEND_ASIO"
#endif

#include <asio.hpp>
#include <asio/ip/tcp.hpp>

#include <atomic>
#include <memory>
#include <mutex>
#include <vector>

namespace megohttp {

    // --- TcpStream ------------------------------------------------------------
    inline TcpStream::TcpStream(std::shared_ptr<Executor> executor,
                                const ResolvedAddress& address,
                                Duration connect_timeout)
        : address_(address) {
        executor_ = std::move(executor);
        auto asio_exec = std::dynamic_pointer_cast<asio_backend::AsioExecutor>(executor_);
        if (asio_exec != nullptr) {
            ioc_ = asio_exec->context();
            asio_executor_ = asio_exec;
        }
        (void)connect_timeout;   // enforced by connect_race's shared deadline
    }

#if defined(MGHTTP_INTERNAL_TESTING)
    inline std::atomic<uint64_t>& TcpStream::closes_posted_to_strand() {
        static std::atomic<uint64_t> n{0};
        return n;
    }
    inline std::atomic<uint64_t>& TcpStream::closes_inline_no_executor() {
        static std::atomic<uint64_t> n{0};
        return n;
    }
#endif

    // Closing on the strand is what makes ~TcpStream safe from any thread.
    // basic_stream_socket's thread-safety clause says "Shared objects: Unsafe ...
    // Other synchronous operations, such as open or close, are not thread safe",
    // so the close must run where the socket was used. The socket is captured by
    // the work item, which therefore also destroys it there.
    inline void TcpStream::close_socket_on_strand() {
        auto sock = std::move(socket_);
        if (!sock) return;
        if (!sock->is_open()) return;

        auto ex = std::dynamic_pointer_cast<asio_backend::AsioExecutor>(asio_executor_);
        if (ex) {
            // try_post, not post: post() silently drops work once the executor is
            // shut down, and a dropped close would leak the descriptor.
            if (ex->try_post([sock]() mutable {
                    asio::error_code ec;
                    sock->close(ec);
                })) {
#if defined(MGHTTP_INTERNAL_TESTING)
                closes_posted_to_strand().fetch_add(1, std::memory_order_relaxed);
#endif
                return;   // socket now owned (and destroyed) by the strand
            }
        }
        // No usable executor: the loop can no longer run, so nothing else can be
        // touching this socket. Close it here.
#if defined(MGHTTP_INTERNAL_TESTING)
        closes_inline_no_executor().fetch_add(1, std::memory_order_relaxed);
#endif
        asio::error_code ec;
        sock->close(ec);
    }

    inline TcpStream::~TcpStream() {
        if (closing_ || !socket_) return;
        closing_ = true;
        open_ = false;
        close_socket_on_strand();
    }

    inline void TcpStream::start(ReadyCallback on_ready) {
        ready_cb_ = std::move(on_ready);
        if (ioc_ == nullptr) {
            if (auto cb = std::move(ready_cb_)) {
                cb(VoidResult{Error{ErrorCode::NotImplemented, ErrorPhase::TcpConnect,
                                    string("TcpStream requires an Asio executor")}});
            }
            return;
        }

        asio::ip::tcp::endpoint ep;
        if (address_.family == ResolvedAddress::Family::IPv4 &&
            address_.bytes.size() == 4) {
            asio::ip::address_v4::bytes_type b{};
            std::memcpy(b.data(), address_.bytes.data(), 4);
            ep = asio::ip::tcp::endpoint(asio::ip::address_v4(b), address_.port);
        } else if (address_.family == ResolvedAddress::Family::IPv6 &&
                   address_.bytes.size() == 16) {
            asio::ip::address_v6::bytes_type b{};
            std::memcpy(b.data(), address_.bytes.data(), 16);
            ep = asio::ip::tcp::endpoint(asio::ip::address_v6(b), address_.port);
        } else {
            if (auto cb = std::move(ready_cb_)) {
                cb(VoidResult{Error{ErrorCode::InvalidArgument, ErrorPhase::TcpConnect,
                                    string("unusable resolved address")}});
            }
            return;
        }

        // Share the pool's strand even when an external context has several drivers.
        auto ex = std::static_pointer_cast<asio_backend::AsioExecutor>(asio_executor_);
        socket_ = std::make_shared<asio::ip::tcp::socket>(ex->strand());
        socket_->open(ep.protocol());
        socket_->async_connect(ep,
            [self = shared_from_this()](const asio::error_code& ec) {
                on_connect(std::move(self), ec);
            });
    }

    inline void TcpStream::on_connect(std::shared_ptr<TcpStream> self,
                                      const asio::error_code& ec) {
        auto cb = std::move(self->ready_cb_);
        if (!cb) return;

        if (ec) {
            self->open_ = false;
            cb(VoidResult{Error{ErrorCode::ConnectFailed, ErrorPhase::TcpConnect,
                                megohttp::format("connect failed: {}", ec.message())}});
            return;
        }
        self->open_ = true;
        cb(VoidResult{});
    }

    inline void TcpStream::async_read_some(ReadCallback cb) {
        if (!open_ || closing_) {
            if (cb) cb(Error{ErrorCode::ConnectionClosed, ErrorPhase::Receive,
                             string("read on a closed stream")});
            return;
        }
        if (read_cb_) {
            if (cb) cb(Error{ErrorCode::InvalidArgument, ErrorPhase::Receive,
                             string("another read is already outstanding")});
            return;
        }
        read_cb_ = std::move(cb);

        // read_stage_ is a member, and the handler below captures `self`, so the
        // buffer is guaranteed valid until the completion handler runs: that is
        // exactly what Asio requires ("ownership of the underlying memory blocks
        // is retained by the caller, which must guarantee that they remain valid
        // until the completion handler is called").
        asio::mutable_buffer mb(read_stage_.data(), read_stage_.size());
        socket_->async_read_some(mb,
            [self = shared_from_this()](const asio::error_code& ec, size_t n) {
                on_read(std::move(self), ec, n);
            });
    }

    inline void TcpStream::on_read(std::shared_ptr<TcpStream> self,
                                   const asio::error_code& ec, size_t n) {
        auto cb = std::move(self->read_cb_);
        self->read_cb_ = nullptr;

        if (ec) {
            // Only a real EOF is "the peer closed the connection cleanly". A
            // reset is a transport failure: the message may have been truncated,
            // and reporting it as EOF would let a Content-Length or chunked body
            // look complete when half of it never arrived. libuv distinguishes
            // these two cases; this backend must do the same or the two backends
            // disagree about what a truncated response is.
            if (ec == asio::error::eof) {
                self->open_ = false;
                if (cb) cb(string_view{});   // empty view = clean EOF
            } else if (ec == asio::error::connection_reset) {
                self->open_ = false;
                if (cb) {
                    cb(Error{ErrorCode::ConnectionReset, ErrorPhase::Receive,
                             string("connection reset by peer")});
                }
            } else {
                self->open_ = false;
                if (cb) {
                    cb(Error{ErrorCode::ConnectionReset, ErrorPhase::Receive,
                             megohttp::format("read error: {}", ec.message())});
                }
            }
            return;
        }
        size_t len = n;
        if (len > self->read_stage_.size()) len = self->read_stage_.size();
        // The view points into read_stage_ and is valid only for this callback.
        if (cb) cb(string_view(reinterpret_cast<const char*>(self->read_stage_.data()), len));
    }

    inline void TcpStream::async_write(const uint8_t* data, size_t size, WriteCallback cb) {
        if (!open_ || closing_) {
            if (cb) cb(Error{ErrorCode::ConnectionClosed, ErrorPhase::Send,
                             string("write on a closed stream")});
            return;
        }
        if (write_) {
            if (cb) cb(Error{ErrorCode::InvalidArgument, ErrorPhase::Send,
                             string("another write is already outstanding")});
            return;
        }
        auto pw = std::make_shared<PendingWrite>();
        pw->bytes = std::make_shared<std::vector<uint8_t>>(data, data + size);
        pw->total = size;
        pw->cb = std::move(cb);
        write_ = pw;
        resume_write();
    }

    inline void TcpStream::resume_write() {
        if (!write_) return;
        const uint8_t* base = write_->bytes->data() + write_->written;
        size_t remain = write_->total - write_->written;
        asio::const_buffer cb(base, remain);
        asio::async_write(*socket_, cb,
            [self = shared_from_this()](const asio::error_code& ec, size_t n) {
                on_write(std::move(self), ec, n);
            });
    }

    inline void TcpStream::on_write(std::shared_ptr<TcpStream> self,
                                    const asio::error_code& ec, size_t n) {
        auto pw = std::move(self->write_);
        if (!pw) return;

        if (ec) {
            self->open_ = false;
            if (pw->cb) {
                pw->cb(Error{ErrorCode::ConnectionReset, ErrorPhase::Send,
                             megohttp::format("write error: {}", ec.message())});
            }
            return;
        }
        pw->written += n;
        if (pw->written < pw->total) {
            // Partial write: schedule the remainder.
            self->write_ = std::move(pw);
            self->resume_write();
            return;
        }
        if (pw->cb) pw->cb(pw->total);
    }

    inline void TcpStream::async_close(CloseCallback cb) {
        if (closing_) {
            // Already closing: the existing path will notify. Drop the new cb
            // to avoid a double callback; the caller must not rely on
            // a second close delivering a second notification.
            return;
        }
        closing_ = true;
        close_cb_ = std::move(cb);
        open_ = false;

        // Close on the strand and fire the callback there, exactly once.
        auto self = shared_from_this();
        auto ex = std::dynamic_pointer_cast<asio_backend::AsioExecutor>(asio_executor_);
        if (ex && !ex->is_in_loop_thread()) {
            ex->post([self]() {
                if (self->socket_ && self->socket_->is_open()) {
                    asio::error_code ec;
                    self->socket_->close(ec);
                }
                if (self->close_cb_) {
                    auto c = std::move(self->close_cb_);
                    c();
                }
            });
        } else {
            if (socket_ && socket_->is_open()) {
                asio::error_code ec;
                socket_->close(ec);
            }
            if (close_cb_) {
                auto c = std::move(close_cb_);
                c();
            }
        }
    }

    inline bool TcpStream::is_open() const noexcept { return open_; }

    inline void TcpStream::set_keep_alive(bool enable, Duration) {
        if (ioc_ == nullptr) return;
        asio::error_code ec;
        socket_->set_option(asio::socket_base::keep_alive(enable), ec);
    }

    inline void TcpStream::set_no_delay(bool enable) {
        if (ioc_ == nullptr) return;
        asio::error_code ec;
        socket_->set_option(asio::ip::tcp::no_delay(enable), ec);
    }

} // namespace megohttp

#endif
