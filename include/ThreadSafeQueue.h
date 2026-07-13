#pragma once
#include <queue>
#include <mutex>
#include <condition_variable>

template <typename T>
class ThreadSafeQueue {
public:
    // Cấu hình dung lượng hàng đợi mặc định là 50,000 gói tin để tránh starvation
    // và khống chế RAM ở mức an toàn (~100MB cho gói tin 2KB)
    explicit ThreadSafeQueue(size_t max_capacity = 50000) 
        : max_capacity_(max_capacity), shutdown_(false) {}
    
    // Đẩy một phần tử vào hàng đợi. Nếu hàng đợi đầy, chặn luồng đẩy (Producer)
    void push(T value) {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_producer_.wait(lock, [this] {
            return queue_.size() < max_capacity_ || shutdown_;
        });
        
        if (shutdown_) {
            return;
        }
        
        queue_.push(std::move(value));
        cv_consumer_.notify_one();
    }
    
    // Lấy một phần tử ra khỏi hàng đợi. Nếu hàng đợi rỗng, chặn luồng lấy (Consumer)
    bool pop(T& value) {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_consumer_.wait(lock, [this] {
            return !queue_.empty() || shutdown_;
        });
        
        if (queue_.empty() && shutdown_) {
            return false;
        }
        
        value = std::move(queue_.front());
        queue_.pop();
        
        // Đánh thức luồng đẩy (Producer) đang bị block do hàng đợi đầy
        cv_producer_.notify_one();
        return true;
    }
    
    // Đóng hàng đợi, giải phóng tất cả các luồng đang chờ (cả Producer và Consumer)
    void shutdown() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            shutdown_ = true;
        }
        cv_consumer_.notify_all();
        cv_producer_.notify_all();
    }
    
    // Kiểm tra hàng đợi có trống không
    bool empty() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.empty();
    }
    
    // Lấy kích thước hàng đợi hiện tại
    size_t size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.size();
    }

private:
    std::queue<T> queue_;
    size_t max_capacity_;
    mutable std::mutex mutex_;
    std::condition_variable cv_consumer_;
    std::condition_variable cv_producer_;
    bool shutdown_;
};
