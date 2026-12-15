#pragma once
#include "lanlink/update/check.hpp"
#include <memory>
#include <mutex>
namespace lanlink::ui {
class UpdateModel {
  public:
    explicit UpdateModel(update::Fetch fetch = {});
    ~UpdateModel();
    UpdateModel(const UpdateModel&) = delete;
    UpdateModel& operator=(const UpdateModel&) = delete;
    bool request();
    [[nodiscard]] update::Release snapshot() const;
    [[nodiscard]] const update::Installed& installed() const { return installed_; }

  private:
    struct Shared {
        std::mutex mutex;
        update::Release result;
        bool closing = false;
    };
    const update::Installed installed_;
    update::Fetch fetch_;
    std::shared_ptr<Shared> shared_;
};
} // namespace lanlink::ui
