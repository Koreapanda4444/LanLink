#include "update_model.hpp"
#include <thread>
namespace lanlink::ui {
UpdateModel::UpdateModel(update::Fetch fetch)
    : installed_(update::installed_build()), fetch_(std::move(fetch)), shared_(std::make_shared<Shared>()) {}
UpdateModel::~UpdateModel() {
    std::lock_guard lock(shared_->mutex);
    shared_->closing = true;
}
bool UpdateModel::request() {
    {
        std::lock_guard lock(shared_->mutex);
        if (shared_->closing || shared_->result.status == update::Status::checking)
            return false;
        shared_->result = {};
        shared_->result.status = update::Status::checking;
    }
    try {
        // The worker owns only its shared result and immutable build identity, never UI objects.
        std::thread([state = shared_, installed = installed_, fetch = fetch_] {
            auto result = update::check(installed, fetch);
            std::lock_guard lock(state->mutex);
            if (!state->closing)
                state->result = std::move(result);
        }).detach();
    } catch (const std::exception& error) {
        std::lock_guard lock(shared_->mutex);
        shared_->result.status = update::Status::failed;
        shared_->result.error = error.what();
    }
    return true;
}
update::Release UpdateModel::snapshot() const {
    std::lock_guard lock(shared_->mutex);
    return shared_->result;
}
} // namespace lanlink::ui
